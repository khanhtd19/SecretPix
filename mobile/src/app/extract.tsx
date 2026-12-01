
import { useState } from 'react';

import {
  View,
  Text,
  StyleSheet,
  ScrollView,
  Pressable,
  Image,
  Alert,
  ActivityIndicator,
  TextInput,
} from 'react-native';

import { useRouter } from 'expo-router';
import * as ImagePicker from 'expo-image-picker';
import * as Sharing from 'expo-sharing';
import { File, Paths } from 'expo-file-system';
import { StatusBar } from 'expo-status-bar';

import {
  extractDataLSB,
} from '../utils/steganography';

import {
  decryptTwoFactor,
  hasRecipientKeyPair,
} from '../utils/twoFactorEncryption';

// ======================================================
// KIỂU DỮ LIỆU
// ======================================================

type ExtractedFile = {
  uri: string;
  name: string;
  mimeType: string;
  size: number;
};

type ExtractedPayload =
  | {
      type: 'text';
      content: string;
    }
  | {
      type: 'file';
      file: ExtractedFile;
    };

// ======================================================
// HÀM HỖ TRỢ
// ======================================================

// Chuyển Uint8Array thành chuỗi UTF-8.
function decodeUtf8(bytes: Uint8Array): string {
  let encoded = '';

  for (let i = 0; i < bytes.length; i++) {
    encoded += `%${bytes[i]
      .toString(16)
      .padStart(2, '0')}`;
  }

  try {
    return decodeURIComponent(encoded);
  } catch {
    throw new Error(
      'Không thể đọc nội dung UTF-8. Dữ liệu có thể đã bị hỏng.'
    );
  }
}

// Đọc số nguyên 16-bit theo Big Endian.
function readUint16(
  data: Uint8Array,
  offset: number
): number {
  if (offset + 2 > data.length) {
    throw new Error('Cấu trúc dữ liệu không hợp lệ.');
  }

  return (
    (data[offset] << 8) |
    data[offset + 1]
  );
}

// Đọc số nguyên 32-bit theo Big Endian.
function readUint32(
  data: Uint8Array,
  offset: number
): number {
  if (offset + 4 > data.length) {
    throw new Error('Cấu trúc dữ liệu không hợp lệ.');
  }

  return (
    data[offset] * 16777216 +
    data[offset + 1] * 65536 +
    data[offset + 2] * 256 +
    data[offset + 3]
  );
}

// Chuyển dung lượng byte sang dạng dễ đọc.
function formatBytes(bytes: number): string {
  if (bytes < 1024) {
    return `${bytes} B`;
  }

  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(2)} KB`;
  }

  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

// Làm sạch tên file trước khi lưu.
function sanitizeFileName(name: string): string {
  const cleaned = name
    .replace(/[\\/:*?"<>|]/g, '_')
    .replace(/\.\./g, '_')
    .trim();

  return cleaned || 'secretpix-restored-file';
}

// ======================================================
// PHÂN TÍCH PAYLOAD SPXF
// ======================================================

function parsePayload(
  data: Uint8Array
): {
  type: 'text';
  content: string;
} | {
  type: 'file';
  name: string;
  mimeType: string;
  fileBytes: Uint8Array;
} {
  if (data.length < 5) {
    throw new Error(
      'Dữ liệu sau giải mã quá ngắn hoặc không hợp lệ.'
    );
  }

  // Kiểm tra chữ ký SPXF.
  const magic = String.fromCharCode(
    data[0],
    data[1],
    data[2],
    data[3]
  );

  if (magic !== 'SPXF') {
    throw new Error(
      'Không nhận diện được định dạng dữ liệu SecretPix.'
    );
  }

  const type = data[4];

  // --------------------------------------------------
  // LOẠI 0: VĂN BẢN
  // --------------------------------------------------

  if (type === 0) {
    if (data.length < 9) {
      throw new Error(
        'Cấu trúc thông điệp văn bản không hợp lệ.'
      );
    }

    const contentLength = readUint32(data, 5);

    if (
      contentLength > data.length - 9 ||
      contentLength !== data.length - 9
    ) {
      throw new Error(
        'Độ dài thông điệp không khớp với dữ liệu.'
      );
    }

    const contentBytes = data.slice(9);

    return {
      type: 'text',
      content: decodeUtf8(contentBytes),
    };
  }

  // --------------------------------------------------
  // LOẠI 1: FILE PDF / DOCX
  // --------------------------------------------------

  if (type === 1) {
    if (data.length < 13) {
      throw new Error(
        'Cấu trúc file không hợp lệ.'
      );
    }

    const nameLength = readUint16(data, 5);
    const mimeLength = readUint16(data, 7);
    const fileLength = readUint32(data, 9);

    const totalLength =
      13 + nameLength + mimeLength + fileLength;

    if (totalLength !== data.length) {
      throw new Error(
        'Kích thước file không khớp với dữ liệu đã khôi phục.'
      );
    }

    let offset = 13;

    const nameBytes = data.slice(
      offset,
      offset + nameLength
    );

    offset += nameLength;

    const mimeBytes = data.slice(
      offset,
      offset + mimeLength
    );

    offset += mimeLength;

    const fileBytes = data.slice(
      offset,
      offset + fileLength
    );

    const name = decodeUtf8(nameBytes);
    const mimeType = decodeUtf8(mimeBytes);

    if (!name || !fileBytes.length) {
      throw new Error(
        'Thông tin file không hợp lệ.'
      );
    }

    return {
      type: 'file',
      name,
      mimeType,
      fileBytes,
    };
  }

  throw new Error(
    'Loại dữ liệu này chưa được SecretPix hỗ trợ.'
  );
}

// ======================================================
// LƯU FILE ĐÃ KHÔI PHỤC
// ======================================================

async function saveRestoredFile(
  name: string,
  bytes: Uint8Array
): Promise<string> {
  const safeName = sanitizeFileName(name);

  const outputFile = new File(
    Paths.cache,
    `restored-${Date.now()}-${safeName}`
  );

  outputFile.create();

  outputFile.write(bytes);

  return outputFile.uri;
}

// ======================================================
// MÀN HÌNH KHÔI PHỤC THÔNG ĐIỆP
// ======================================================

export default function ExtractScreen() {
  const router = useRouter();

  // Hình ảnh được chọn.
  const [image, setImage] = useState<string | null>(null);

  // Kích thước hình ảnh.
  const [imageSize, setImageSize] = useState({
    width: 0,
    height: 0,
  });

  // Mật khẩu giải mã.
  const [password, setPassword] = useState('');

  // Hiện hoặc ẩn mật khẩu.
  const [showPassword, setShowPassword] = useState(false);

  // Trạng thái xử lý.
  const [loading, setLoading] = useState(false);

  // Kết quả văn bản.
  const [extractedMessage, setExtractedMessage] = useState('');

  // Kết quả file.
  const [extractedFile, setExtractedFile] =
    useState<ExtractedFile | null>(null);

  // Thông tin trạng thái kết quả.
  const [extractStatus, setExtractStatus] = useState('');

  // ====================================================
  // CHỌN ẢNH CẦN KHÔI PHỤC
  // ====================================================

  const pickImage = async () => {
    try {
      const result =
        await ImagePicker.launchImageLibraryAsync({
          mediaTypes: ['images'],
          allowsEditing: false,
          quality: 1,
        });

      if (
        result.canceled ||
        result.assets.length === 0
      ) {
        return;
      }

      const selectedImage = result.assets[0];

      setImage(selectedImage.uri);

      setImageSize({
        width: selectedImage.width,
        height: selectedImage.height,
      });

      // Xóa kết quả cũ.
      setExtractedMessage('');
      setExtractedFile(null);
      setExtractStatus('');
    } catch {
      Alert.alert(
        'Lỗi',
        'Không thể mở thư viện hình ảnh.'
      );
    }
  };

  // ====================================================
  // KHÔI PHỤC THÔNG ĐIỆP
  // ====================================================

  const handleExtract = async () => {
    // Kiểm tra hình ảnh.
    if (!image) {
      Alert.alert(
        'Thiếu hình ảnh',
        'Vui lòng chọn ảnh chứa dữ liệu bí mật.'
      );

      return;
    }

    // Kiểm tra mật khẩu.
    if (!password.trim()) {
      Alert.alert(
        'Thiếu mật khẩu',
        'Vui lòng nhập mật khẩu giải mã.'
      );

      return;
    }

    if (password.length < 8) {
      Alert.alert(
        'Mật khẩu không hợp lệ',
        'Mật khẩu cần có ít nhất 8 ký tự.'
      );

      return;
    }

    setLoading(true);

    setExtractedMessage('');
    setExtractedFile(null);
    setExtractStatus('');

    try {
      // ==========================================
      // BƯỚC 1: KIỂM TRA KHÓA RIÊNG TƯ
      // ==========================================

      const hasKey = await hasRecipientKeyPair();

      if (!hasKey) {
        throw new Error(
          'Thiết bị chưa có khóa riêng tư để giải mã. Vui lòng tạo hoặc khôi phục cặp khóa người nhận trước khi tiếp tục.'
        );
      }

      // ==========================================
      // BƯỚC 2: ĐỌC BYTE ẢNH GỐC
      // ==========================================

      // Không chuyển ảnh bằng ImageManipulator.
      // Việc chuyển đổi ảnh có thể làm mất dữ liệu LSB.

      const imageFile = new File(image);

      const pngBytes = await imageFile.bytes();

      // ==========================================
      // BƯỚC 3: TRÍCH XUẤT DỮ LIỆU BẰNG LSB
      // ==========================================

      let encryptedPayload: Uint8Array;

      try {
        encryptedPayload = extractDataLSB(
          new Uint8Array(pngBytes)
        );
      } catch {
        throw new Error(
          'Không tìm thấy dữ liệu SecretPix trong ảnh hoặc dữ liệu ảnh đã bị hỏng. Hãy chọn đúng file PNG gốc, không gửi ảnh qua chế độ gửi ảnh thông thường.'
        );
      }

      // ==========================================
      // BƯỚC 4: GIẢI MÃ HAI LỚP
      // ==========================================

      let plainPayload: Uint8Array;

      try {
        plainPayload = await decryptTwoFactor(
          encryptedPayload,
          password
        );
      } catch {
        throw new Error(
          'Không thể mở khóa dữ liệu. Mật khẩu không đúng, khóa riêng tư không khớp hoặc dữ liệu ảnh đã bị thay đổi.'
        );
      }

      // ==========================================
      // BƯỚC 5: PHÂN TÍCH DỮ LIỆU SPXF
      // ==========================================

      const parsed = parsePayload(plainPayload);

      // ==========================================
      // BƯỚC 6: HIỂN THỊ KẾT QUẢ
      // ==========================================

      if (parsed.type === 'text') {
        setExtractedMessage(parsed.content);
        setExtractedFile(null);

        setExtractStatus(
          'Đã xác thực dữ liệu và khôi phục thông điệp thành công.'
        );

        Alert.alert(
          'Thành công',
          'Thông điệp đã được trích xuất và giải mã bằng hai lớp bảo mật.'
        );
      } else {
        const fileUri = await saveRestoredFile(
          parsed.name,
          parsed.fileBytes
        );

        setExtractedMessage('');

        setExtractedFile({
          uri: fileUri,
          name: parsed.name,
          mimeType: parsed.mimeType,
          size: parsed.fileBytes.length,
        });

        setExtractStatus(
          'Đã xác thực dữ liệu và khôi phục file thành công.'
        );

        Alert.alert(
          'Thành công',
          `Đã khôi phục file ${parsed.name}.`
        );
      }
    } catch (error) {
      const errorMessage =
        error instanceof Error
          ? error.message
          : 'Đã xảy ra lỗi khi khôi phục dữ liệu.';

      setExtractedMessage('');
      setExtractedFile(null);
      setExtractStatus('');

      Alert.alert(
        'Không thể khôi phục',
        errorMessage
      );
    } finally {
      setLoading(false);
    }
  };

  // ====================================================
  // CHIA SẺ FILE ĐÃ KHÔI PHỤC
  // ====================================================

  const handleShareFile = async () => {
    if (!extractedFile) {
      return;
    }

    try {
      const available = await Sharing.isAvailableAsync();

      if (!available) {
        Alert.alert(
          'Không hỗ trợ',
          'Thiết bị không hỗ trợ chức năng chia sẻ file.'
        );

        return;
      }

      const extension = extractedFile.name
        .split('.')
        .pop()
        ?.toLowerCase();

      const uti =
        extension === 'pdf'
          ? 'com.adobe.pdf'
          : 'org.openxmlformats.wordprocessingml.document';

      await Sharing.shareAsync(extractedFile.uri, {
        mimeType: extractedFile.mimeType,
        dialogTitle: 'Chia sẻ file đã khôi phục',
        UTI: uti,
      });
    } catch {
      Alert.alert(
        'Lỗi',
        'Không thể chia sẻ file đã khôi phục.'
      );
    }
  };

  // ====================================================
  // GIAO DIỆN
  // ====================================================

  return (
    <View style={styles.container}>
      <StatusBar style="light" />

      <ScrollView
        contentContainerStyle={styles.content}
        keyboardShouldPersistTaps="handled"
      >
        {/* HEADER */}
        <View style={styles.header}>
          <Pressable
            style={styles.backButton}
            onPress={() => router.back()}
            disabled={loading}
          >
            <Text style={styles.backText}>‹</Text>
          </Pressable>

          <View>
            <Text style={styles.headerTitle}>
              Khôi phục thông điệp
            </Text>

            <Text style={styles.headerSubtitle}>
              MESSAGE EXTRACTION
            </Text>
          </View>
        </View>

        {/* GIỚI THIỆU */}
        <View style={styles.intro}>
          <Text style={styles.introTitle}>
            Tìm lại thông điệp
          </Text>

          <Text style={styles.introDescription}>
            Chọn file PNG gốc đã được sử dụng để giấu tin.
            Nhập mật khẩu và sử dụng khóa riêng tư của
            người nhận để khôi phục nội dung bí mật.
          </Text>
        </View>

        {/* CHỌN ẢNH */}
        <Text style={styles.sectionTitle}>
          01. CHỌN HÌNH ẢNH
        </Text>

        <Pressable
          style={styles.imageBox}
          onPress={pickImage}
          disabled={loading}
        >
          {loading ? (
            <ActivityIndicator
              size="large"
              color="#60A5FA"
            />
          ) : image ? (
            <Image
              source={{ uri: image }}
              style={styles.preview}
              resizeMode="contain"
            />
          ) : (
            <>
              <Text style={styles.imageIcon}>
                🔍
              </Text>

              <Text style={styles.imageTitle}>
                Chưa chọn hình ảnh
              </Text>

              <Text style={styles.imageDescription}>
                Chọn file PNG gốc đã được giấu thông điệp
              </Text>

              <View style={styles.chooseButton}>
                <Text style={styles.chooseButtonText}>
                  + Chọn hình ảnh
                </Text>
              </View>
            </>
          )}
        </Pressable>

        {/* THÔNG TIN ẢNH */}
        {image && (
          <View style={styles.imageInfo}>
            <Text style={styles.infoTitle}>
              THÔNG TIN HÌNH ẢNH
            </Text>

            <Text style={styles.infoText}>
              Độ rộng: {imageSize.width} px
            </Text>

            <Text style={styles.infoText}>
              Chiều cao: {imageSize.height} px
            </Text>

            <Text style={styles.infoText}>
              Định dạng yêu cầu: PNG gốc
            </Text>

            <Pressable
              onPress={pickImage}
              disabled={loading}
            >
              <Text style={styles.changeText}>
                Chọn ảnh khác
              </Text>
            </Pressable>
          </View>
        )}

        {/* MẬT KHẨU */}
        <View style={styles.section}>
          <Text style={styles.sectionTitle}>
            02. MẬT KHẨU GIẢI MÃ
          </Text>

          <View style={styles.passwordContainer}>
            <TextInput
              style={styles.passwordInput}
              placeholder="Nhập mật khẩu đã sử dụng"
              placeholderTextColor="#64748B"
              value={password}
              onChangeText={setPassword}
              secureTextEntry={!showPassword}
              autoCapitalize="none"
              autoCorrect={false}
              editable={!loading}
            />

            <Pressable
              style={styles.eyeButton}
              onPress={() => setShowPassword(!showPassword)}
              disabled={loading}
            >
              <Text style={styles.eyeText}>
                {showPassword ? 'Ẩn' : 'Hiện'}
              </Text>
            </Pressable>
          </View>

          <Text style={styles.passwordHint}>
            Cần đúng mật khẩu và khóa riêng tư của người
            nhận. Hệ thống sử dụng PBKDF2-SHA256,
            HKDF-SHA256, X25519 và AES-256-GCM.
          </Text>
        </View>

        {/* THÔNG TIN KHÓA */}
        <View style={styles.keyInfo}>
          <Text style={styles.keyInfoTitle}>
            🔐 LỚP BẢO MẬT THỨ HAI
          </Text>

          <Text style={styles.keyInfoText}>
            Khóa riêng tư được lưu trên thiết bị người
            nhận. Không gửi khóa riêng tư cho người khác.
            Nếu mất khóa riêng tư, bạn sẽ không thể
            khôi phục dữ liệu.
          </Text>
        </View>

        {/* THÔNG TIN THUẬT TOÁN */}
        <View style={styles.algorithmContainer}>
          <Text style={styles.algorithmTitle}>
            QUY TRÌNH KHÔI PHỤC
          </Text>

          <View style={styles.algorithmRow}>
            <Text style={styles.algorithmName}>
              Trích xuất dữ liệu
            </Text>

            <Text style={styles.algorithmValue}>
              LSB
            </Text>
          </View>

          <View style={styles.algorithmRow}>
            <Text style={styles.algorithmName}>
              Trao đổi khóa
            </Text>

            <Text style={styles.algorithmValue}>
              X25519
            </Text>
          </View>

          <View style={styles.algorithmRow}>
            <Text style={styles.algorithmName}>
              Tạo khóa giải mã
            </Text>

            <Text style={styles.algorithmValue}>
              PBKDF2 + HKDF
            </Text>
          </View>

          <View style={styles.algorithmRow}>
            <Text style={styles.algorithmName}>
              Kiểm tra và giải mã
            </Text>

            <Text style={styles.algorithmValue}>
              AES-256-GCM
            </Text>
          </View>
        </View>

        {/* NÚT KHÔI PHỤC */}
        <Pressable
          style={[
            styles.extractButton,
            (
              !image ||
              !password ||
              password.length < 8 ||
              loading
            ) && styles.disabledButton,
          ]}
          onPress={handleExtract}
          disabled={
            !image ||
            !password ||
            password.length < 8 ||
            loading
          }
        >
          {loading ? (
            <View style={styles.loadingRow}>
              <ActivityIndicator color="#FFFFFF" />

              <Text style={styles.loadingText}>
                Đang trích xuất và giải mã...
              </Text>
            </View>
          ) : (
            <Text style={styles.extractButtonText}>
              🔓  Khôi phục thông điệp
            </Text>
          )}
        </Pressable>

        {/* KẾT QUẢ VĂN BẢN */}
        {extractedMessage !== '' && (
          <View style={styles.resultBox}>
            <Text style={styles.resultTitle}>
              THÔNG ĐIỆP ĐÃ KHÔI PHỤC
            </Text>

            <Text
              style={styles.resultText}
              selectable
            >
              {extractedMessage}
            </Text>

            <View style={styles.successContainer}>
              <Text style={styles.successText}>
                ✓ {extractStatus}
              </Text>
            </View>

            <Pressable
              style={styles.copyButton}
              onPress={() => {
                Alert.alert(
                  'Thông điệp',
                  'Bạn có thể nhấn giữ nội dung phía trên để chọn và sao chép.'
                );
              }}
            >
              <Text style={styles.copyButtonText}>
                Nội dung đã được giải mã
              </Text>
            </Pressable>
          </View>
        )}

        {/* KẾT QUẢ FILE */}
        {extractedFile && (
          <View style={styles.resultBox}>
            <Text style={styles.resultTitle}>
              FILE ĐÃ KHÔI PHỤC
            </Text>

            <Text style={styles.fileIcon}>
              {extractedFile.name
                .toLowerCase()
                .endsWith('.pdf')
                ? '📕'
                : '📘'}
            </Text>

            <Text style={styles.fileName}>
              {extractedFile.name}
            </Text>

            <Text style={styles.fileInfo}>
              Loại file: {extractedFile.mimeType}
            </Text>

            <Text style={styles.fileInfo}>
              Dung lượng: {formatBytes(extractedFile.size)}
            </Text>

            <View style={styles.successContainer}>
              <Text style={styles.successText}>
                ✓ {extractStatus}
              </Text>
            </View>

            <Pressable
              style={styles.copyButton}
              onPress={handleShareFile}
            >
              <Text style={styles.copyButtonText}>
                Chia sẻ file đã khôi phục
              </Text>
            </Pressable>
          </View>
        )}

        {/* CẢNH BÁO TOÀN VẸN */}
        <View style={styles.integrityInfo}>
          <Text style={styles.integrityTitle}>
            🛡 KIỂM TRA TÍNH TOÀN VẸN
          </Text>

          <Text style={styles.integrityText}>
            AES-256-GCM kiểm tra tính xác thực của dữ
            liệu mã hóa trước khi giải mã. Nếu dữ liệu
            bị sửa đổi hoặc bị hỏng, quá trình giải mã
            sẽ thất bại.
          </Text>
        </View>

        {/* FOOTER */}
        <Text style={styles.footer}>
          SECRETPIX • SECURE YOUR MESSAGE
        </Text>
      </ScrollView>
    </View>
  );
}

// ======================================================
// STYLES
// ======================================================

const styles = StyleSheet.create({
  container: {
    flex: 1,
    backgroundColor: '#0B1120',
  },

  content: {
    padding: 22,
    paddingBottom: 45,
  },

  header: {
    flexDirection: 'row',
    alignItems: 'center',
    marginTop: 15,
    marginBottom: 30,
    gap: 15,
  },

  backButton: {
    width: 42,
    height: 42,
    borderRadius: 12,
    backgroundColor: '#1E293B',
    alignItems: 'center',
    justifyContent: 'center',
  },

  backText: {
    color: '#FFFFFF',
    fontSize: 32,
    marginTop: -5,
  },

  headerTitle: {
    color: '#FFFFFF',
    fontSize: 20,
    fontWeight: 'bold',
  },

  headerSubtitle: {
    color: '#60A5FA',
    fontSize: 10,
    letterSpacing: 2,
    marginTop: 4,
  },

  intro: {
    marginBottom: 25,
  },

  introTitle: {
    color: '#FFFFFF',
    fontSize: 24,
    fontWeight: 'bold',
  },

  introDescription: {
    color: '#94A3B8',
    fontSize: 14,
    lineHeight: 22,
    marginTop: 8,
  },

  section: {
    marginTop: 28,
  },

  sectionTitle: {
    color: '#60A5FA',
    fontSize: 12,
    fontWeight: 'bold',
    letterSpacing: 1,
    marginBottom: 13,
  },

  imageBox: {
    minHeight: 230,
    backgroundColor: '#172033',
    borderWidth: 1,
    borderColor: '#3B82F6',
    borderStyle: 'dashed',
    borderRadius: 18,
    alignItems: 'center',
    justifyContent: 'center',
    padding: 15,
    overflow: 'hidden',
  },

  imageIcon: {
    fontSize: 42,
    marginBottom: 12,
  },

  imageTitle: {
    color: '#FFFFFF',
    fontSize: 16,
    fontWeight: 'bold',
  },

  imageDescription: {
    color: '#94A3B8',
    fontSize: 12,
    marginTop: 7,
    textAlign: 'center',
  },

  preview: {
    width: '100%',
    height: 260,
  },

  chooseButton: {
    backgroundColor: '#2563EB',
    paddingHorizontal: 22,
    paddingVertical: 12,
    borderRadius: 10,
    marginTop: 18,
  },

  chooseButtonText: {
    color: '#FFFFFF',
    fontWeight: 'bold',
  },

  imageInfo: {
    backgroundColor: '#172033',
    borderRadius: 12,
    padding: 15,
    marginTop: 12,
  },

  infoTitle: {
    color: '#60A5FA',
    fontSize: 12,
    fontWeight: 'bold',
    marginBottom: 10,
  },

  infoText: {
    color: '#CBD5E1',
    fontSize: 12,
    marginBottom: 8,
  },

  changeText: {
    color: '#60A5FA',
    fontSize: 13,
    fontWeight: 'bold',
    marginTop: 5,
  },

  passwordContainer: {
    flexDirection: 'row',
    alignItems: 'center',
    backgroundColor: '#172033',
    borderRadius: 13,
    borderWidth: 1,
    borderColor: '#334155',
    paddingHorizontal: 12,
  },

  passwordInput: {
    flex: 1,
    height: 52,
    color: '#FFFFFF',
    fontSize: 13,
  },

  eyeButton: {
    padding: 8,
  },

  eyeText: {
    color: '#60A5FA',
    fontWeight: 'bold',
    fontSize: 12,
  },

  passwordHint: {
    color: '#FBBF24',
    fontSize: 11,
    lineHeight: 18,
    marginTop: 9,
  },

  keyInfo: {
    backgroundColor: '#172033',
    borderWidth: 1,
    borderColor: '#92400E',
    borderRadius: 13,
    padding: 15,
    marginTop: 20,
  },

  keyInfoTitle: {
    color: '#FBBF24',
    fontSize: 11,
    fontWeight: 'bold',
    marginBottom: 9,
  },

  keyInfoText: {
    color: '#CBD5E1',
    fontSize: 12,
    lineHeight: 19,
  },

  algorithmContainer: {
    backgroundColor: '#172033',
    borderRadius: 13,
    padding: 15,
    marginTop: 24,
    borderWidth: 1,
    borderColor: '#334155',
  },

  algorithmTitle: {
    color: '#60A5FA',
    fontSize: 11,
    fontWeight: 'bold',
    letterSpacing: 1,
    marginBottom: 12,
  },

  algorithmRow: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    marginBottom: 10,
  },

  algorithmName: {
    color: '#94A3B8',
    fontSize: 12,
  },

  algorithmValue: {
    color: '#FFFFFF',
    fontSize: 12,
    fontWeight: 'bold',
  },

  extractButton: {
    backgroundColor: '#2563EB',
    padding: 17,
    borderRadius: 13,
    alignItems: 'center',
    marginTop: 30,
  },

  disabledButton: {
    backgroundColor: '#334155',
  },

  extractButtonText: {
    color: '#FFFFFF',
    fontSize: 15,
    fontWeight: 'bold',
  },

  loadingRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 10,
  },

  loadingText: {
    color: '#FFFFFF',
    fontSize: 14,
  },

  resultBox: {
    backgroundColor: '#172033',
    borderWidth: 1,
    borderColor: '#334155',
    borderRadius: 13,
    padding: 17,
    marginTop: 25,
  },

  resultTitle: {
    color: '#34D399',
    fontSize: 12,
    fontWeight: 'bold',
    marginBottom: 12,
  },

  resultText: {
    color: '#FFFFFF',
    fontSize: 14,
    lineHeight: 23,
  },

  fileIcon: {
    fontSize: 42,
    textAlign: 'center',
    marginVertical: 12,
  },

  fileName: {
    color: '#FFFFFF',
    fontSize: 15,
    fontWeight: 'bold',
    textAlign: 'center',
    marginBottom: 12,
  },

  fileInfo: {
    color: '#CBD5E1',
    fontSize: 12,
    marginBottom: 8,
  },

  successContainer: {
    backgroundColor: '#064E3B',
    borderRadius: 8,
    padding: 10,
    marginTop: 15,
  },

  successText: {
    color: '#6EE7B7',
    fontSize: 11,
    lineHeight: 18,
  },

  copyButton: {
    backgroundColor: '#1D4ED8',
    padding: 12,
    borderRadius: 10,
    alignItems: 'center',
    marginTop: 15,
  },

  copyButtonText: {
    color: '#FFFFFF',
    fontWeight: 'bold',
    fontSize: 12,
  },

  integrityInfo: {
    backgroundColor: '#172033',
    borderWidth: 1,
    borderColor: '#334155',
    borderRadius: 13,
    padding: 15,
    marginTop: 24,
  },

  integrityTitle: {
    color: '#34D399',
    fontSize: 11,
    fontWeight: 'bold',
    marginBottom: 9,
  },

  integrityText: {
    color: '#CBD5E1',
    fontSize: 12,
    lineHeight: 19,
  },

  footer: {
    color: '#64748B',
    fontSize: 10,
    textAlign: 'center',
    marginTop: 30,
    letterSpacing: 1,
  },
});
