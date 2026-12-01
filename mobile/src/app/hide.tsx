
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
import * as ImageManipulator from 'expo-image-manipulator';
import * as DocumentPicker from 'expo-document-picker';
import * as Sharing from 'expo-sharing';

import { File, Paths } from 'expo-file-system';

import { StatusBar } from 'expo-status-bar';

import {
  hideDataLSB,
  getMessageCapacity,
  getUtf8ByteLength,
} from '../utils/steganography';

import {
  encryptTwoFactor,
} from '../utils/twoFactorEncryption';

// =====================================================
// CẤU HÌNH
// =====================================================

type DataMode = 'text' | 'file';

type SecretFile = {
  uri: string;
  name: string;
  size: number;
  mimeType: string;
  extension: string;
};

const FILE_MAGIC = new Uint8Array([
  83, 80, 88, 70,
]); // SPXF

const MAX_TEXT_LENGTH = 10000;

// =====================================================
// CHUYỂN BASE64 THÀNH BYTE
// =====================================================

function base64ToBytes(base64: string): Uint8Array {
  const alphabet =
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

  const clean = base64.replace(/[^A-Za-z0-9+/=]/g, '');

  if (clean.length === 0 || clean.length % 4 !== 0) {
    throw new Error(
      'Dữ liệu Base64 của ảnh không hợp lệ.'
    );
  }

  const padding = clean.endsWith('==')
    ? 2
    : clean.endsWith('=')
      ? 1
      : 0;

  const outputLength =
    Math.floor((clean.length * 3) / 4) - padding;

  const output = new Uint8Array(
    Math.max(0, outputLength)
  );

  let outputIndex = 0;

  for (let i = 0; i < clean.length; i += 4) {
    const a = alphabet.indexOf(clean[i]);
    const b = alphabet.indexOf(clean[i + 1]);

    const c =
      clean[i + 2] === '='
        ? 0
        : alphabet.indexOf(clean[i + 2]);

    const d =
      clean[i + 3] === '='
        ? 0
        : alphabet.indexOf(clean[i + 3]);

    if (a < 0 || b < 0 || c < 0 || d < 0) {
      throw new Error(
        'Dữ liệu Base64 của ảnh không hợp lệ.'
      );
    }

    const value =
      (a << 18) |
      (b << 12) |
      (c << 6) |
      d;

    if (outputIndex < output.length) {
      output[outputIndex++] = (value >> 16) & 255;
    }

    if (outputIndex < output.length) {
      output[outputIndex++] = (value >> 8) & 255;
    }

    if (outputIndex < output.length) {
      output[outputIndex++] = value & 255;
    }
  }

  return output;
}

// =====================================================
// CHUYỂN CHUỖI THÀNH BYTE UTF-8
// =====================================================

function utf8Encode(value: string): Uint8Array {
  const encoded = encodeURIComponent(value);
  const bytes: number[] = [];

  for (let i = 0; i < encoded.length;) {
    if (encoded[i] === '%') {
      bytes.push(
        parseInt(encoded.slice(i + 1, i + 3), 16)
      );

      i += 3;
    } else {
      bytes.push(encoded.charCodeAt(i));
      i++;
    }
  }

  return new Uint8Array(bytes);
}

// =====================================================
// GHÉP CÁC MẢNG BYTE
// =====================================================

function concatBytes(
  ...arrays: Uint8Array[]
): Uint8Array {
  const totalLength = arrays.reduce(
    (sum, item) => sum + item.length,
    0
  );

  const result = new Uint8Array(totalLength);

  let offset = 0;

  for (const item of arrays) {
    result.set(item, offset);
    offset += item.length;
  }

  return result;
}

// =====================================================
// ĐÓNG GÓI DỮ LIỆU VĂN BẢN
// =====================================================

// Cấu trúc:
// SPXF + loại dữ liệu (0) + độ dài nội dung + nội dung.

function createTextPayload(
  message: string
): Uint8Array {
  const messageBytes = utf8Encode(message);

  const header = new Uint8Array([
    ...FILE_MAGIC,
    0,
    (messageBytes.length >>> 24) & 255,
    (messageBytes.length >>> 16) & 255,
    (messageBytes.length >>> 8) & 255,
    messageBytes.length & 255,
  ]);

  return concatBytes(header, messageBytes);
}

// =====================================================
// ĐÓNG GÓI DỮ LIỆU FILE
// =====================================================

// Cấu trúc:
// SPXF
// 1 byte loại dữ liệu = 1
// 2 byte độ dài tên file
// 2 byte độ dài MIME
// 4 byte độ dài file
// Tên file UTF-8
// MIME UTF-8
// Nội dung file gốc.

function createFilePayload(
  fileData: Uint8Array,
  fileName: string,
  mimeType: string
): Uint8Array {
  const nameBytes = utf8Encode(fileName);
  const mimeBytes = utf8Encode(mimeType);

  if (nameBytes.length > 65535 || mimeBytes.length > 65535) {
    throw new Error(
      'Tên file hoặc định dạng file quá dài.'
    );
  }

  if (fileData.length === 0) {
    throw new Error(
      'File được chọn không có dữ liệu.'
    );
  }

  if (fileData.length > 0xffffffff) {
    throw new Error(
      'File vượt quá giới hạn kích thước hỗ trợ.'
    );
  }

  const header = new Uint8Array(13);

  header.set(FILE_MAGIC, 0);

  header[4] = 1;

  header[5] = (nameBytes.length >>> 8) & 255;
  header[6] = nameBytes.length & 255;

  header[7] = (mimeBytes.length >>> 8) & 255;
  header[8] = mimeBytes.length & 255;

  header[9] = (fileData.length >>> 24) & 255;
  header[10] = (fileData.length >>> 16) & 255;
  header[11] = (fileData.length >>> 8) & 255;
  header[12] = fileData.length & 255;

  return concatBytes(
    header,
    nameBytes,
    mimeBytes,
    fileData
  );
}

// =====================================================
// ĐỊNH DẠNG DUNG LƯỢNG
// =====================================================

function formatBytes(bytes: number): string {
  if (bytes < 1024) {
    return `${bytes} B`;
  }

  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(2)} KB`;
  }

  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

// =====================================================
// KIỂM TRA FILE
// =====================================================

function getFileExtension(name: string): string {
  const index = name.lastIndexOf('.');

  if (index < 0) {
    return '';
  }

  return name.slice(index).toLowerCase();
}

function isSupportedFile(
  name: string,
  mimeType: string
): boolean {
  const extension = getFileExtension(name);

  const isPDF =
    extension === '.pdf' ||
    mimeType === 'application/pdf';

  const isDOCX =
    extension === '.docx' ||
    mimeType ===
      'application/vnd.openxmlformats-officedocument.wordprocessingml.document';

  return isPDF || isDOCX;
}

function normalizeMimeType(
  extension: string,
  mimeType: string
): string {
  if (extension === '.pdf') {
    return 'application/pdf';
  }

  if (extension === '.docx') {
    return 'application/vnd.openxmlformats-officedocument.wordprocessingml.document';
  }

  return mimeType || 'application/octet-stream';
}

// =====================================================
// MÀN HÌNH GIẤU TIN
// =====================================================

export default function HideScreen() {
  const router = useRouter();

  // Loại dữ liệu.
  const [dataMode, setDataMode] = useState<DataMode>('text');

  // Thông tin hình ảnh.
  const [image, setImage] = useState<string | null>(null);

  const [imageSize, setImageSize] = useState({
    width: 0,
    height: 0,
  });

  // Nội dung văn bản.
  const [message, setMessage] = useState('');

  // File bí mật.
  const [secretFile, setSecretFile] = useState<SecretFile | null>(
    null
  );

  // Mật khẩu ổ khóa thứ nhất.
  const [password, setPassword] = useState('');

  // Public Key ổ khóa thứ hai.
  const [recipientPublicKey, setRecipientPublicKey] = useState('');

  // Hiện/ẩn mật khẩu.
  const [showPassword, setShowPassword] = useState(false);

  // Hiện/ẩn Public Key.
  const [showPublicKey, setShowPublicKey] = useState(false);

  // Trạng thái xử lý.
  const [loading, setLoading] = useState(false);

  // Dung lượng ảnh.
  const [capacity, setCapacity] = useState<number | null>(null);

  // Kết quả ảnh.
  const [resultImage, setResultImage] = useState<string | null>(
    null
  );

  // Dung lượng dữ liệu sau mã hóa.
  const [encryptedSize, setEncryptedSize] = useState<number | null>(
    null
  );

  // ===================================================
  // XÓA KẾT QUẢ CŨ
  // ===================================================

  const resetResult = () => {
    setResultImage(null);
    setCapacity(null);
    setEncryptedSize(null);
  };

  // ===================================================
  // CHỌN ẢNH
  // ===================================================

  const pickImage = async () => {
    try {
      const result =
        await ImagePicker.launchImageLibraryAsync({
          mediaTypes: ['images'],
          allowsEditing: false,
          quality: 1,
        });

      if (result.canceled || result.assets.length === 0) {
        return;
      }

      const selectedImage = result.assets[0];

      setImage(selectedImage.uri);

      setImageSize({
        width: selectedImage.width,
        height: selectedImage.height,
      });

      resetResult();
    } catch {
      Alert.alert(
        'Lỗi',
        'Không thể mở thư viện hình ảnh.'
      );
    }
  };

  // ===================================================
  // CHỌN FILE PDF HOẶC DOCX
  // ===================================================

  const pickSecretFile = async () => {
    try {
      const result =
        await DocumentPicker.getDocumentAsync({
          type: [
            'application/pdf',
            'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
          ],
          copyToCacheDirectory: true,
          multiple: false,
        });

      if (result.canceled || result.assets.length === 0) {
        return;
      }

      const selected = result.assets[0];

      if (!isSupportedFile(
        selected.name,
        selected.mimeType || ''
      )) {
        Alert.alert(
          'File không được hỗ trợ',
          'SecretPix hiện chỉ hỗ trợ file PDF và DOCX.'
        );

        return;
      }

      const extension = getFileExtension(selected.name);

      const mimeType = normalizeMimeType(
        extension,
        selected.mimeType || ''
      );

      setSecretFile({
        uri: selected.uri,
        name: selected.name,
        size: selected.size || 0,
        mimeType,
        extension,
      });

      resetResult();
    } catch (error) {
      Alert.alert(
        'Lỗi',
        error instanceof Error
          ? error.message
          : 'Không thể chọn file.'
      );
    }
  };

  // ===================================================
  // ĐỌC DỮ LIỆU FILE
  // ===================================================

  const readSecretFile = async (
    file: SecretFile
  ): Promise<Uint8Array> => {
    const inputFile = new File(file.uri);

    const fileBytes = await inputFile.bytes();

    if (fileBytes.length === 0) {
      throw new Error(
        'Không thể đọc nội dung file hoặc file đang trống.'
      );
    }

    return new Uint8Array(fileBytes);
  };

  // ===================================================
  // LẤY DỮ LIỆU ĐẦU VÀO
  // ===================================================

  const getPlainPayload = async (): Promise<Uint8Array> => {
    if (dataMode === 'text') {
      if (!message.trim()) {
        throw new Error(
          'Vui lòng nhập nội dung bí mật.'
        );
      }

      if (message.length > MAX_TEXT_LENGTH) {
        throw new Error(
          'Thông điệp vượt quá 10000 ký tự.'
        );
      }

      return createTextPayload(message);
    }

    if (!secretFile) {
      throw new Error(
        'Vui lòng chọn file PDF hoặc DOCX.'
      );
    }

    const fileBytes = await readSecretFile(secretFile);

    return createFilePayload(
      fileBytes,
      secretFile.name,
      secretFile.mimeType
    );
  };

  // ===================================================
  // KIỂM TRA PUBLIC KEY
  // ===================================================

  const validatePublicKey = (): boolean => {
    const key = recipientPublicKey.trim();

    if (!/^[0-9a-fA-F]{64}$/.test(key)) {
      Alert.alert(
        'Public Key không hợp lệ',
        'Public Key X25519 phải gồm đúng 64 ký tự hex (0-9, a-f).'
      );

      return false;
    }

    return true;
  };

  // ===================================================
  // GIẤU DỮ LIỆU
  // ===================================================

  const handleHideMessage = async () => {
    if (!image) {
      Alert.alert(
        'Thiếu hình ảnh',
        'Vui lòng chọn ảnh PNG hoặc ảnh đầu vào trước.'
      );

      return;
    }

    if (dataMode === 'text' && !message.trim()) {
      Alert.alert(
        'Thiếu thông điệp',
        'Vui lòng nhập nội dung bí mật.'
      );

      return;
    }

    if (dataMode === 'file' && !secretFile) {
      Alert.alert(
        'Thiếu tập tin',
        'Vui lòng chọn file PDF hoặc DOCX.'
      );

      return;
    }

    if (!password.trim()) {
      Alert.alert(
        'Thiếu mật khẩu',
        'Vui lòng nhập mật khẩu ổ khóa thứ nhất.'
      );

      return;
    }

    if (password.length < 8) {
      Alert.alert(
        'Mật khẩu quá ngắn',
        'Mật khẩu phải có ít nhất 8 ký tự.'
      );

      return;
    }

    if (!validatePublicKey()) {
      return;
    }

    setLoading(true);
    resetResult();

    try {
      // ==============================================
      // BƯỚC 1: CHUYỂN ẢNH ĐẦU VÀO SANG PNG
      // ==============================================

      const converted =
        await ImageManipulator.manipulateAsync(
          image,
          [],
          {
            format: ImageManipulator.SaveFormat.PNG,
            compress: 1,
            base64: true,
          }
        );

      if (!converted.base64) {
        throw new Error(
          'Không thể chuyển ảnh thành dữ liệu PNG.'
        );
      }

      // ==============================================
      // BƯỚC 2: CHUYỂN PNG SANG BYTE
      // ==============================================

      const pngBytes = base64ToBytes(
        converted.base64
      );

      // ==============================================
      // BƯỚC 3: KIỂM TRA DUNG LƯỢNG ẢNH
      // ==============================================

      const availableCapacity =
        getMessageCapacity(pngBytes);

      setCapacity(availableCapacity);

      // ==============================================
      // BƯỚC 4: ĐỌC DỮ LIỆU VĂN BẢN HOẶC FILE
      // ==============================================

      const plainPayload = await getPlainPayload();

      // ==============================================
      // BƯỚC 5: MÃ HÓA HAI LỚP
      // ==============================================

      const encryptedPayload = await encryptTwoFactor(
        plainPayload,
        password,
        recipientPublicKey.trim()
      );

      setEncryptedSize(encryptedPayload.length);

      // ==============================================
      // BƯỚC 6: KIỂM TRA DUNG LƯỢNG SAU MÃ HÓA
      // ==============================================

      if (encryptedPayload.length > availableCapacity) {
        throw new Error(
          `Ảnh chỉ chứa tối đa ${formatBytes(
            availableCapacity
          )}, nhưng dữ liệu sau mã hóa cần ${formatBytes(
            encryptedPayload.length
          )}. Vui lòng chọn ảnh lớn hơn hoặc file nhỏ hơn.`
        );
      }

      // ==============================================
      // BƯỚC 7: GIẤU DỮ LIỆU BẰNG LSB
      // ==============================================

      const outputPng = hideDataLSB(
        pngBytes,
        encryptedPayload
      );

      // ==============================================
      // BƯỚC 8: TẠO FILE PNG
      // ==============================================

      const outputFile = new File(
        Paths.cache,
        `secretpix-${Date.now()}.png`
      );

      outputFile.create();

      await outputFile.write(outputPng);

      // ==============================================
      // BƯỚC 9: HIỂN THỊ ẢNH KẾT QUẢ
      // ==============================================

      setResultImage(outputFile.uri);

      Alert.alert(
        'Thành công',
        'Dữ liệu đã được mã hóa hai lớp và giấu vào ảnh PNG. Hãy chia sẻ ảnh dưới dạng tệp để hạn chế ứng dụng nhắn tin xử lý lại ảnh.'
      );

    } catch (error) {
      const errorMessage =
        error instanceof Error
          ? error.message
          : 'Đã xảy ra lỗi khi giấu dữ liệu.';

      Alert.alert(
        'Không thể giấu tin',
        errorMessage
      );
    } finally {
      setLoading(false);
    }
  };

  // ===================================================
  // CHIA SẺ ẢNH DƯỚI DẠNG TỆP
  // ===================================================

  const shareResult = async () => {
    if (!resultImage) {
      return;
    }

    try {
      const available = await Sharing.isAvailableAsync();

      if (!available) {
        Alert.alert(
          'Không hỗ trợ chia sẻ',
          'Thiết bị hiện không hỗ trợ chức năng chia sẻ.'
        );

        return;
      }

      await Sharing.shareAsync(resultImage, {
        mimeType: 'application/octet-stream',
        dialogTitle: 'Chia sẻ tệp PNG SecretPix',
        UTI: 'public.png',
      });
    } catch {
      Alert.alert(
        'Lỗi chia sẻ',
        'Không thể mở bảng chia sẻ tệp PNG.'
      );
    }
  };

  // ===================================================
  // THÔNG TIN HIỂN THỊ
  // ===================================================

  const messageBytes = getUtf8ByteLength(message);

  const publicKeyValid =
    /^[0-9a-fA-F]{64}$/.test(
      recipientPublicKey.trim()
    );

  const canSubmit =
    !!image &&
    !!password &&
    password.length >= 8 &&
    publicKeyValid &&
    !loading &&
    (
      dataMode === 'text'
        ? !!message.trim()
        : !!secretFile
    );

  // ===================================================
  // GIAO DIỆN
  // ===================================================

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
              Giấu thông điệp
            </Text>

            <Text style={styles.headerSubtitle}>
              IMAGE STEGANOGRAPHY
            </Text>
          </View>
        </View>

        {/* GIỚI THIỆU */}

        <View style={styles.intro}>
          <Text style={styles.introTitle}>
            Tạo thông điệp bí mật
          </Text>

          <Text style={styles.introDescription}>
            Chọn văn bản hoặc tài liệu, nhập hai yếu tố
            bảo mật và giấu dữ liệu vào ảnh PNG.
          </Text>
        </View>

        {/* CHỌN LOẠI DỮ LIỆU */}

        <Text style={styles.sectionTitle}>
          01. LOẠI DỮ LIỆU BÍ MẬT
        </Text>

        <View style={styles.modeContainer}>
          <Pressable
            style={[
              styles.modeButton,
              dataMode === 'text' && styles.modeButtonActive,
            ]}
            onPress={() => {
              setDataMode('text');
              resetResult();
            }}
            disabled={loading}
          >
            <Text
              style={[
                styles.modeButtonText,
                dataMode === 'text' &&
                  styles.modeButtonTextActive,
              ]}
            >
              Văn bản
            </Text>
          </Pressable>

          <Pressable
            style={[
              styles.modeButton,
              dataMode === 'file' && styles.modeButtonActive,
            ]}
            onPress={() => {
              setDataMode('file');
              resetResult();
            }}
            disabled={loading}
          >
            <Text
              style={[
                styles.modeButtonText,
                dataMode === 'file' &&
                  styles.modeButtonTextActive,
              ]}
            >
              PDF / DOCX
            </Text>
          </Pressable>
        </View>

        {/* NỘI DUNG VĂN BẢN */}

        {dataMode === 'text' && (
          <View style={styles.section}>
            <Text style={styles.sectionTitle}>
              02. THÔNG ĐIỆP BÍ MẬT
            </Text>

            <TextInput
              style={styles.messageInput}
              placeholder="Nhập nội dung bí mật tại đây..."
              placeholderTextColor="#64748B"
              multiline
              textAlignVertical="top"
              value={message}
              onChangeText={(value) => {
                setMessage(value);
                resetResult();
              }}
              maxLength={MAX_TEXT_LENGTH}
              editable={!loading}
            />

            <View style={styles.counterRow}>
              <Text style={styles.counterText}>
                {message.length}/{MAX_TEXT_LENGTH} ký tự
              </Text>

              <Text style={styles.counterText}>
                {messageBytes} byte UTF-8
              </Text>
            </View>
          </View>
        )}

        {/* CHỌN FILE */}

        {dataMode === 'file' && (
          <View style={styles.section}>
            <Text style={styles.sectionTitle}>
              02. TẬP TIN BÍ MẬT
            </Text>

            <Pressable
              style={styles.filePicker}
              onPress={pickSecretFile}
              disabled={loading}
            >
              <Text style={styles.fileIcon}>
                📄
              </Text>

              <Text style={styles.filePickerTitle}>
                Chọn file PDF hoặc DOCX
              </Text>

              <Text style={styles.filePickerDescription}>
                Chọn tài liệu từ bộ nhớ điện thoại
              </Text>

              <View style={styles.chooseButton}>
                <Text style={styles.chooseButtonText}>
                  + Chọn tập tin
                </Text>
              </View>
            </Pressable>

            {secretFile && (
              <View style={styles.fileInfo}>
                <Text style={styles.fileName}>
                  {secretFile.name}
                </Text>

                <Text style={styles.infoText}>
                  Định dạng: {secretFile.extension.toUpperCase().replace('.', '')}
                </Text>

                <Text style={styles.infoText}>
                  Dung lượng: {formatBytes(secretFile.size)}
                </Text>

                <Pressable
                  onPress={pickSecretFile}
                  disabled={loading}
                >
                  <Text style={styles.changeText}>
                    Chọn file khác
                  </Text>
                </Pressable>
              </View>
            )}
          </View>
        )}

        {/* CHỌN ẢNH */}

        <View style={styles.section}>
          <Text style={styles.sectionTitle}>
            03. HÌNH ẢNH CHỨA TIN
          </Text>

          <Pressable
            style={styles.imageBox}
            onPress={pickImage}
            disabled={loading}
          >
            {image ? (
              <Image
                source={{ uri: image }}
                style={styles.preview}
                resizeMode="contain"
              />
            ) : (
              <>
                <Text style={styles.imageIcon}>
                  🖼️
                </Text>

                <Text style={styles.imageTitle}>
                  Chưa chọn hình ảnh
                </Text>

                <Text style={styles.imageDescription}>
                  Nhấn vào đây để chọn ảnh từ thư viện
                </Text>

                <View style={styles.chooseButton}>
                  <Text style={styles.chooseButtonText}>
                    + Chọn hình ảnh
                  </Text>
                </View>
              </>
            )}
          </Pressable>

          {image && (
            <View style={styles.imageInfo}>
              <Text style={styles.infoText}>
                Kích thước: {imageSize.width} × {imageSize.height} px
              </Text>

              <Text style={styles.infoText}>
                Định dạng đầu ra: PNG
              </Text>

              {capacity !== null && (
                <Text style={styles.infoText}>
                  Dung lượng chứa tối đa: {formatBytes(capacity)}
                </Text>
              )}

              {encryptedSize !== null && (
                <Text style={styles.infoText}>
                  Dữ liệu sau mã hóa: {formatBytes(encryptedSize)}
                </Text>
              )}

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
        </View>

        {/* Ổ KHÓA THỨ NHẤT */}

        <View style={styles.section}>
          <Text style={styles.sectionTitle}>
            04. Ổ KHÓA THỨ NHẤT – MẬT KHẨU
          </Text>

          <View style={styles.passwordContainer}>
            <TextInput
              style={styles.passwordInput}
              placeholder="Nhập mật khẩu (ít nhất 8 ký tự)"
              placeholderTextColor="#64748B"
              value={password}
              onChangeText={(value) => {
                setPassword(value);
                resetResult();
              }}
              secureTextEntry={!showPassword}
              autoCapitalize="none"
              autoCorrect={false}
              editable={!loading}
            />

            <Pressable
              style={styles.showPasswordButton}
              onPress={() => setShowPassword(!showPassword)}
              disabled={loading}
            >
              <Text style={styles.showPasswordText}>
                {showPassword ? 'Ẩn' : 'Hiện'}
              </Text>
            </Pressable>
          </View>

          <Text style={styles.passwordHint}>
            Mật khẩu được kết hợp với khóa bí mật X25519
            để bảo vệ khóa AES. Hãy gửi mật khẩu cho
            người nhận qua một kênh riêng.
          </Text>
        </View>

        {/* Ổ KHÓA THỨ HAI */}

        <View style={styles.section}>
          <Text style={styles.sectionTitle}>
            05. Ổ KHÓA THỨ HAI – PUBLIC KEY
          </Text>

          <TextInput
            style={styles.publicKeyInput}
            placeholder="Dán Public Key của người nhận tại đây..."
            placeholderTextColor="#64748B"
            value={recipientPublicKey}
            onChangeText={(value) => {
              setRecipientPublicKey(value.trim());
              resetResult();
            }}
            autoCapitalize="none"
            autoCorrect={false}
            multiline
            editable={!loading}
            secureTextEntry={!showPublicKey}
          />

          <Pressable
            style={styles.showKeyButton}
            onPress={() => setShowPublicKey(!showPublicKey)}
            disabled={loading}
          >
            <Text style={styles.showPasswordText}>
              {showPublicKey ? 'Ẩn Public Key' : 'Hiện Public Key'}
            </Text>
          </Pressable>

          <Text
            style={[
              styles.keyStatus,
              recipientPublicKey.length === 0
                ? styles.keyStatusWarning
                : publicKeyValid
                  ? styles.keyStatusSuccess
                  : styles.keyStatusError,
            ]}
          >
            {recipientPublicKey.length === 0
              ? 'Chưa nhập Public Key'
              : publicKeyValid
                ? 'Public Key đúng định dạng 64 ký tự hex'
                : 'Public Key không đúng định dạng'}
          </Text>

          <Text style={styles.passwordHint}>
            Nhập Public Key của người nhận. Không nhập
            Private Key vào ô này. Private Key chỉ được
            lưu trên thiết bị người nhận.
          </Text>
        </View>

        {/* THÔNG TIN THUẬT TOÁN */}

        <View style={styles.algorithmContainer}>
          <Text style={styles.algorithmTitle}>
            PHƯƠNG PHÁP BẢO VỆ
          </Text>

          <View style={styles.algorithmRow}>
            <Text style={styles.algorithmName}>
              Mã hóa dữ liệu
            </Text>

            <Text style={styles.algorithmValue}>
              AES-256-GCM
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
              Dẫn xuất khóa
            </Text>

            <Text style={styles.algorithmValue}>
              PBKDF2 + HKDF-SHA256
            </Text>
          </View>

          <View style={styles.algorithmRow}>
            <Text style={styles.algorithmName}>
              Giấu dữ liệu
            </Text>

            <Text style={styles.algorithmValue}>
              LSB
            </Text>
          </View>
        </View>

        {/* NÚT GIẤU TIN */}

        <Pressable
          style={[
            styles.hideButton,
            !canSubmit && styles.disabledButton,
          ]}
          onPress={handleHideMessage}
          disabled={!canSubmit}
        >
          {loading ? (
            <View style={styles.loadingRow}>
              <ActivityIndicator color="#FFFFFF" />

              <Text style={styles.loadingText}>
                Đang mã hóa và giấu dữ liệu...
              </Text>
            </View>
          ) : (
            <Text style={styles.hideButtonText}>
              🔒  Mã hóa hai lớp và giấu tin
            </Text>
          )}
        </Pressable>

        {/* KẾT QUẢ */}

        {resultImage && (
          <View style={styles.resultContainer}>
            <Text style={styles.resultTitle}>
              ẢNH ĐÃ GIẤU TIN
            </Text>

            <Image
              source={{ uri: resultImage }}
              style={styles.resultPreview}
              resizeMode="contain"
            />

            <Text style={styles.resultDescription}>
              Dữ liệu đã được mã hóa hai lớp và giấu vào
              ảnh PNG. Người nhận cần đúng Private Key
              và mật khẩu để khôi phục nội dung.
            </Text>

            <View style={styles.warningBox}>
              <Text style={styles.warningTitle}>
                LƯU Ý KHI GỬI QUA ZALO
              </Text>

              <Text style={styles.warningText}>
                Hãy gửi ảnh dưới dạng Tệp, không gửi
                bằng chế độ Ảnh thông thường. Việc gửi
                dưới dạng ảnh có thể khiến Zalo nén
                hoặc xử lý lại ảnh và làm mất dữ liệu ẩn.
              </Text>
            </View>

            <Pressable
              style={styles.shareAgainButton}
              onPress={shareResult}
            >
              <Text style={styles.shareAgainText}>
                Chia sẻ PNG dưới dạng tệp
              </Text>
            </Pressable>
          </View>
        )}

        {/* FOOTER */}

        <Text style={styles.footer}>
          SECRETPIX • SECURE YOUR MESSAGE
        </Text>
      </ScrollView>
    </View>
  );
}

// =====================================================
// STYLE
// =====================================================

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
    fontSize: 21,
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

  modeContainer: {
    flexDirection: 'row',
    backgroundColor: '#172033',
    borderRadius: 12,
    padding: 5,
    gap: 7,
  },

  modeButton: {
    flex: 1,
    padding: 13,
    borderRadius: 9,
    alignItems: 'center',
  },

  modeButtonActive: {
    backgroundColor: '#2563EB',
  },

  modeButtonText: {
    color: '#94A3B8',
    fontSize: 13,
    fontWeight: 'bold',
  },

  modeButtonTextActive: {
    color: '#FFFFFF',
  },

  messageInput: {
    minHeight: 145,
    backgroundColor: '#172033',
    borderRadius: 13,
    borderWidth: 1,
    borderColor: '#334155',
    padding: 15,
    color: '#FFFFFF',
    fontSize: 14,
  },

  counterRow: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    marginTop: 9,
  },

  counterText: {
    color: '#64748B',
    fontSize: 11,
  },

  filePicker: {
    minHeight: 190,
    backgroundColor: '#172033',
    borderWidth: 1,
    borderColor: '#3B82F6',
    borderStyle: 'dashed',
    borderRadius: 18,
    alignItems: 'center',
    justifyContent: 'center',
    padding: 18,
  },

  fileIcon: {
    fontSize: 40,
    marginBottom: 12,
  },

  filePickerTitle: {
    color: '#FFFFFF',
    fontSize: 15,
    fontWeight: 'bold',
  },

  filePickerDescription: {
    color: '#94A3B8',
    fontSize: 12,
    marginTop: 7,
  },

  fileInfo: {
    backgroundColor: '#172033',
    borderRadius: 12,
    padding: 15,
    marginTop: 12,
  },

  fileName: {
    color: '#FFFFFF',
    fontSize: 14,
    fontWeight: 'bold',
    marginBottom: 10,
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

  publicKeyInput: {
    minHeight: 85,
    backgroundColor: '#172033',
    borderRadius: 13,
    borderWidth: 1,
    borderColor: '#334155',
    padding: 14,
    color: '#FFFFFF',
    fontSize: 12,
    textAlignVertical: 'top',
  },

  showPasswordButton: {
    paddingHorizontal: 12,
    paddingVertical: 10,
  },

  showPasswordText: {
    color: '#60A5FA',
    fontSize: 13,
    fontWeight: 'bold',
  },

  showKeyButton: {
    alignSelf: 'flex-end',
    padding: 8,
  },

  keyStatus: {
    fontSize: 11,
    marginTop: 5,
  },

  keyStatusWarning: {
    color: '#FBBF24',
  },

  keyStatusSuccess: {
    color: '#4ADE80',
  },

  keyStatusError: {
    color: '#F87171',
  },

  passwordHint: {
    color: '#FBBF24',
    fontSize: 11,
    lineHeight: 18,
    marginTop: 9,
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
    gap: 8,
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

  hideButton: {
    backgroundColor: '#2563EB',
    padding: 17,
    borderRadius: 13,
    alignItems: 'center',
    marginTop: 30,
  },

  disabledButton: {
    backgroundColor: '#334155',
  },

  hideButtonText: {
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

  resultContainer: {
    backgroundColor: '#172033',
    borderRadius: 14,
    padding: 15,
    marginTop: 22,
  },

  resultTitle: {
    color: '#60A5FA',
    fontSize: 12,
    fontWeight: 'bold',
    letterSpacing: 1,
    marginBottom: 12,
  },

  resultPreview: {
    width: '100%',
    height: 240,
  },

  resultDescription: {
    color: '#94A3B8',
    fontSize: 12,
    lineHeight: 19,
    marginTop: 10,
  },

  warningBox: {
    backgroundColor: '#352A17',
    borderRadius: 10,
    padding: 12,
    marginTop: 14,
  },

  warningTitle: {
    color: '#FBBF24',
    fontSize: 11,
    fontWeight: 'bold',
    marginBottom: 7,
  },

  warningText: {
    color: '#FDE68A',
    fontSize: 11,
    lineHeight: 18,
  },

  shareAgainButton: {
    backgroundColor: '#1D4ED8',
    padding: 13,
    borderRadius: 10,
    alignItems: 'center',
    marginTop: 15,
  },

  shareAgainText: {
    color: '#FFFFFF',
    fontWeight: 'bold',
    fontSize: 13,
  },

  footer: {
    color: '#64748B',
    fontSize: 10,
    textAlign: 'center',
    marginTop: 25,
    letterSpacing: 1,
  },
});
