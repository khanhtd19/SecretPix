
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
} from 'react-native';

import { useRouter } from 'expo-router';
import * as ImagePicker from 'expo-image-picker';
import * as ImageManipulator from 'expo-image-manipulator';
import { StatusBar } from 'expo-status-bar';

import { decodePng } from '../utils/steganography';

// Thông tin ảnh được chọn.
type ImageInfo = {
  uri: string;
  width: number;
  height: number;
};

// Kết quả so sánh hai ảnh.
type ComparisonResult = {
  width: number;
  height: number;
  mse: number;
  psnr: number;
  changedPixels: number;
  totalPixels: number;
  changedPercentage: number;
};

// Kết quả đánh giá chất lượng.
type QualityInfo = {
  title: string;
  description: string;
};

// Chuyển Base64 thành Uint8Array.
function base64ToBytes(base64: string): Uint8Array {
  const cleanBase64 = base64
    .replace(/^data:image\/\w+;base64,/, '')
    .replace(/\s/g, '');

  const alphabet =
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

  const lookup = new Int16Array(128).fill(-1);

  for (let i = 0; i < alphabet.length; i++) {
    lookup[alphabet.charCodeAt(i)] = i;
  }

  const output = new Uint8Array(
    Math.floor((cleanBase64.length * 3) / 4)
  );

  let buffer = 0;
  let bits = 0;
  let outputIndex = 0;

  for (let i = 0; i < cleanBase64.length; i++) {
    const charCode = cleanBase64.charCodeAt(i);

    if (charCode === 61) {
      break;
    }

    if (charCode >= 128 || lookup[charCode] === -1) {
      throw new Error('Dữ liệu Base64 của ảnh không hợp lệ.');
    }

    buffer = (buffer << 6) | lookup[charCode];
    bits += 6;

    if (bits >= 8) {
      bits -= 8;

      output[outputIndex++] =
        (buffer >>> bits) & 255;

      buffer &= (1 << bits) - 1;
    }
  }

  return output.subarray(0, outputIndex);
}

// Chuyển ảnh được chọn thành PNG và lấy dữ liệu byte.
async function convertImageToPngBytes(
  uri: string
): Promise<Uint8Array> {
  const converted =
    await ImageManipulator.manipulateAsync(
      uri,
      [],
      {
        format: ImageManipulator.SaveFormat.PNG,
        compress: 1,
        base64: true,
      }
    );

  if (!converted.base64) {
    throw new Error(
      'Không thể đọc dữ liệu hình ảnh.'
    );
  }

  return base64ToBytes(converted.base64);
}

// Tính MSE, PSNR và số pixel thay đổi.
function calculateImageMetrics(
  original: ReturnType<typeof decodePng>,
  processed: ReturnType<typeof decodePng>
): ComparisonResult {
  if (
    original.width !== processed.width ||
    original.height !== processed.height
  ) {
    throw new Error(
      'Hai ảnh không cùng kích thước. Không thể so sánh.'
    );
  }

  const width = original.width;
  const height = original.height;

  const totalPixels = width * height;

  if (
    !Number.isSafeInteger(totalPixels) ||
    totalPixels <= 0
  ) {
    throw new Error(
      'Kích thước ảnh không hợp lệ.'
    );
  }

  const originalChannels = original.channels;
  const processedChannels = processed.channels;

  if (
    (originalChannels !== 3 && originalChannels !== 4) ||
    (processedChannels !== 3 && processedChannels !== 4)
  ) {
    throw new Error(
      'Ảnh phải có định dạng RGB hoặc RGBA.'
    );
  }

  if (
    original.pixels.length !==
      totalPixels * originalChannels ||
    processed.pixels.length !==
      totalPixels * processedChannels
  ) {
    throw new Error(
      'Dữ liệu pixel của ảnh không đầy đủ.'
    );
  }

  let squaredErrorSum = 0;
  let changedPixels = 0;

  // So sánh từng pixel, chỉ xét 3 kênh RGB.
  for (let i = 0; i < totalPixels; i++) {
    const originalIndex = i * originalChannels;
    const processedIndex = i * processedChannels;

    let pixelChanged = false;

    for (let channel = 0; channel < 3; channel++) {
      const originalValue =
        original.pixels[originalIndex + channel];

      const processedValue =
        processed.pixels[processedIndex + channel];

      const difference =
        originalValue - processedValue;

      squaredErrorSum += difference * difference;

      if (difference !== 0) {
        pixelChanged = true;
      }
    }

    if (pixelChanged) {
      changedPixels++;
    }
  }

  // MSE tính trên tổng số kênh RGB.
  const mse =
    squaredErrorSum / (totalPixels * 3);

  // PSNR = 10 * log10(255² / MSE).
  const psnr =
    mse === 0
      ? Infinity
      : 10 * Math.log10((255 * 255) / mse);

  const changedPercentage =
    (changedPixels / totalPixels) * 100;

  return {
    width,
    height,
    mse,
    psnr,
    changedPixels,
    totalPixels,
    changedPercentage,
  };
}

// Đánh giá chất lượng dựa trên PSNR.
function getQualityInfo(psnr: number): QualityInfo {
  if (psnr === Infinity) {
    return {
      title: 'Hoàn hảo',
      description:
        'Hai ảnh giống nhau hoàn toàn về giá trị RGB. Không phát hiện pixel thay đổi.',
    };
  }

  if (psnr >= 50) {
    return {
      title: 'Rất tốt',
      description:
        'Sai khác giữa hai ảnh rất nhỏ. Chất lượng hình ảnh gần như được giữ nguyên.',
    };
  }

  if (psnr >= 40) {
    return {
      title: 'Tốt',
      description:
        'Hai ảnh có mức độ khác biệt thấp. Chất lượng hình ảnh được bảo toàn tốt.',
    };
  }

  if (psnr >= 30) {
    return {
      title: 'Khá',
      description:
        'Ảnh có một số thay đổi nhưng chất lượng tổng thể vẫn tương đối tốt.',
    };
  }

  if (psnr >= 20) {
    return {
      title: 'Trung bình',
      description:
        'Sự khác biệt giữa hai ảnh đã tương đối rõ ràng.',
    };
  }

  return {
    title: 'Kém',
    description:
      'Hai ảnh có mức độ sai khác lớn. Chất lượng ảnh sau xử lý bị ảnh hưởng đáng kể.',
  };
}

// Hiển thị số liệu.
function formatNumber(value: number, digits = 4): string {
  return value.toLocaleString('vi-VN', {
    maximumFractionDigits: digits,
  });
}

export default function CompareScreen() {
  const router = useRouter();

  const [originalImage, setOriginalImage] =
    useState<ImageInfo | null>(null);

  const [processedImage, setProcessedImage] =
    useState<ImageInfo | null>(null);

  const [loadingOriginal, setLoadingOriginal] =
    useState(false);

  const [loadingProcessed, setLoadingProcessed] =
    useState(false);

  const [comparing, setComparing] = useState(false);

  const [comparisonResult, setComparisonResult] =
    useState<ComparisonResult | null>(null);

  // Chọn ảnh từ thư viện.
  const pickImage = async (
    type: 'original' | 'processed'
  ) => {
    try {
      if (type === 'original') {
        setLoadingOriginal(true);
      } else {
        setLoadingProcessed(true);
      }

      // Mở thư viện ảnh.
      const result =
        await ImagePicker.launchImageLibraryAsync({
          mediaTypes: ['images'],
          allowsEditing: false,
          quality: 1,
        });

      if (!result.canceled && result.assets.length > 0) {
        const selected = result.assets[0];

        if (!selected.width || !selected.height) {
          throw new Error(
            'Không đọc được kích thước hình ảnh.'
          );
        }

        const imageInfo: ImageInfo = {
          uri: selected.uri,
          width: selected.width,
          height: selected.height,
        };

        if (type === 'original') {
          setOriginalImage(imageInfo);
        } else {
          setProcessedImage(imageInfo);
        }

        // Xóa kết quả cũ khi thay đổi ảnh.
        setComparisonResult(null);
      }
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Không thể chọn hình ảnh.';

      Alert.alert('Lỗi chọn ảnh', message);
    } finally {
      setLoadingOriginal(false);
      setLoadingProcessed(false);
    }
  };

  // Thực hiện so sánh hai ảnh.
  const handleCompare = async () => {
    if (!originalImage) {
      Alert.alert(
        'Thiếu ảnh gốc',
        'Vui lòng chọn hình ảnh ban đầu.'
      );
      return;
    }

    if (!processedImage) {
      Alert.alert(
        'Thiếu ảnh sau xử lý',
        'Vui lòng chọn hình ảnh đã giấu thông điệp.'
      );
      return;
    }

    // Kiểm tra kích thước ban đầu.
    if (
      originalImage.width !== processedImage.width ||
      originalImage.height !== processedImage.height
    ) {
      Alert.alert(
        'Kích thước không khớp',
        'Hai hình ảnh phải có cùng chiều rộng và chiều cao.'
      );
      return;
    }

    try {
      setComparing(true);
      setComparisonResult(null);

      // Chuyển cả hai ảnh sang PNG.
      const originalBytes =
        await convertImageToPngBytes(originalImage.uri);

      const processedBytes =
        await convertImageToPngBytes(processedImage.uri);

      // Giải mã PNG thành dữ liệu pixel.
      const originalDecoded =
        decodePng(originalBytes);

      const processedDecoded =
        decodePng(processedBytes);

      // Kiểm tra kích thước thực tế sau giải mã.
      if (
        originalDecoded.width !== processedDecoded.width ||
        originalDecoded.height !== processedDecoded.height
      ) {
        throw new Error(
          'Kích thước ảnh sau khi giải mã không khớp.'
        );
      }

      // Tính toán các chỉ số.
      const metrics = calculateImageMetrics(
        originalDecoded,
        processedDecoded
      );

      setComparisonResult(metrics);

      Alert.alert(
        'So sánh thành công',
        'Đã hoàn tất phân tích chất lượng hai hình ảnh.'
      );
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Đã xảy ra lỗi khi so sánh hình ảnh.';

      Alert.alert(
        'Không thể so sánh',
        message +
          '\n\nVui lòng kiểm tra lại định dạng và dữ liệu ảnh.'
      );
    } finally {
      setComparing(false);
    }
  };

  // Đánh giá chất lượng hiện tại.
  const quality = comparisonResult
    ? getQualityInfo(comparisonResult.psnr)
    : null;

  return (
    <View style={styles.container}>
      <StatusBar style="light" />

      <ScrollView
        contentContainerStyle={styles.content}
      >
        {/* Header */}
        <View style={styles.header}>
          <Pressable
            style={styles.backButton}
            onPress={() => router.back()}
          >
            <Text style={styles.backText}>‹</Text>
          </Pressable>

          <View>
            <Text style={styles.headerTitle}>
              So sánh hình ảnh
            </Text>

            <Text style={styles.headerSubtitle}>
              IMAGE QUALITY ANALYSIS
            </Text>
          </View>
        </View>

        {/* Giới thiệu */}
        <View style={styles.intro}>
          <Text style={styles.introTitle}>
            Đánh giá chất lượng ảnh
          </Text>

          <Text style={styles.introDescription}>
            So sánh ảnh gốc với ảnh sau khi giấu thông điệp
            để đánh giá mức độ thay đổi của hình ảnh.
          </Text>
        </View>

        {/* Ảnh gốc */}
        <View style={styles.section}>
          <Text style={styles.sectionTitle}>
            01. HÌNH ẢNH GỐC
          </Text>

          <Pressable
            style={styles.imageBox}
            onPress={() => pickImage('original')}
            disabled={loadingOriginal || comparing}
          >
            {loadingOriginal ? (
              <ActivityIndicator
                size="large"
                color="#60A5FA"
              />
            ) : originalImage ? (
              <Image
                source={{ uri: originalImage.uri }}
                style={styles.preview}
                resizeMode="contain"
              />
            ) : (
              <>
                <Text style={styles.imageIcon}>🖼️</Text>

                <Text style={styles.imageTitle}>
                  Chưa chọn ảnh gốc
                </Text>

                <Text style={styles.imageDescription}>
                  Chọn ảnh trước khi giấu thông điệp
                </Text>

                <View style={styles.chooseButton}>
                  <Text style={styles.chooseButtonText}>
                    + Chọn ảnh gốc
                  </Text>
                </View>
              </>
            )}
          </Pressable>

          {originalImage && (
            <View style={styles.infoBox}>
              <Text style={styles.infoText}>
                Kích thước: {originalImage.width} ×{' '}
                {originalImage.height} px
              </Text>

              <Pressable
                onPress={() => pickImage('original')}
                disabled={comparing}
              >
                <Text style={styles.changeText}>
                  Thay đổi ảnh gốc
                </Text>
              </Pressable>
            </View>
          )}
        </View>

        {/* Ảnh sau xử lý */}
        <View style={styles.section}>
          <Text style={styles.sectionTitle}>
            02. HÌNH ẢNH SAU KHI GIẤU TIN
          </Text>

          <Pressable
            style={styles.imageBox}
            onPress={() => pickImage('processed')}
            disabled={loadingProcessed || comparing}
          >
            {loadingProcessed ? (
              <ActivityIndicator
                size="large"
                color="#60A5FA"
              />
            ) : processedImage ? (
              <Image
                source={{ uri: processedImage.uri }}
                style={styles.preview}
                resizeMode="contain"
              />
            ) : (
              <>
                <Text style={styles.imageIcon}>🔐</Text>

                <Text style={styles.imageTitle}>
                  Chưa chọn ảnh sau xử lý
                </Text>

                <Text style={styles.imageDescription}>
                  Chọn ảnh PNG đã được giấu thông điệp
                </Text>

                <View style={styles.chooseButton}>
                  <Text style={styles.chooseButtonText}>
                    + Chọn ảnh sau xử lý
                  </Text>
                </View>
              </>
            )}
          </Pressable>

          {processedImage && (
            <View style={styles.infoBox}>
              <Text style={styles.infoText}>
                Kích thước: {processedImage.width} ×{' '}
                {processedImage.height} px
              </Text>

              <Pressable
                onPress={() => pickImage('processed')}
                disabled={comparing}
              >
                <Text style={styles.changeText}>
                  Thay đổi ảnh sau xử lý
                </Text>
              </Pressable>
            </View>
          )}
        </View>

        {/* Nút so sánh */}
        <Pressable
          style={[
            styles.compareButton,
            comparing && styles.disabledButton,
          ]}
          onPress={handleCompare}
          disabled={comparing || loadingOriginal || loadingProcessed}
        >
          {comparing ? (
            <View style={styles.loadingRow}>
              <ActivityIndicator
                color="#FFFFFF"
                size="small"
              />

              <Text style={styles.compareButtonText}>
                Đang phân tích hình ảnh...
              </Text>
            </View>
          ) : (
            <Text style={styles.compareButtonText}>
              📊  So sánh hình ảnh
            </Text>
          )}
        </Pressable>

        {/* Kết quả đánh giá */}
        <View style={styles.section}>
          <Text style={styles.sectionTitle}>
            03. CHỈ SỐ ĐÁNH GIÁ CHẤT LƯỢNG
          </Text>

          {/* MSE */}
          <View style={styles.metricCard}>
            <View style={styles.metricHeader}>
              <Text style={styles.metricName}>MSE</Text>

              <Text style={styles.metricTag}>
                Độ sai khác
              </Text>
            </View>

            <Text style={styles.metricValue}>
              {comparisonResult
                ? formatNumber(comparisonResult.mse, 6)
                : '--'}
            </Text>

            <Text style={styles.metricDescription}>
              Mean Squared Error – sai số bình phương
              trung bình giữa các kênh RGB của hai ảnh.
              MSE càng nhỏ thì hai ảnh càng giống nhau.
            </Text>
          </View>

          {/* PSNR */}
          <View style={styles.metricCard}>
            <View style={styles.metricHeader}>
              <Text style={styles.metricName}>PSNR</Text>

              <Text style={styles.metricTag}>
                Chất lượng ảnh
              </Text>
            </View>

            <Text style={styles.metricValue}>
              {comparisonResult
                ? comparisonResult.psnr === Infinity
                  ? '∞ dB'
                  : `${formatNumber(comparisonResult.psnr, 2)} dB`
                : '-- dB'}
            </Text>

            <Text style={styles.metricDescription}>
              Peak Signal-to-Noise Ratio – chỉ số đánh giá
              chất lượng ảnh. PSNR càng cao thì mức độ
              sai khác giữa hai ảnh càng thấp.
            </Text>
          </View>

          {/* Pixel thay đổi */}
          <View style={styles.metricCard}>
            <View style={styles.metricHeader}>
              <Text style={styles.metricName}>
                PIXEL THAY ĐỔI
              </Text>

              <Text style={styles.metricTag}>
                Mức độ thay đổi
              </Text>
            </View>

            <Text style={styles.metricValue}>
              {comparisonResult
                ? formatNumber(
                    comparisonResult.changedPixels,
                    0
                  )
                : '--'}
            </Text>

            <Text style={styles.metricDescription}>
              Tổng số pixel có ít nhất một kênh màu RGB
              khác nhau giữa ảnh gốc và ảnh sau xử lý.
            </Text>

            <View style={styles.pixelInfo}>
              <Text style={styles.pixelInfoText}>
                Tổng số pixel:{' '}
                {comparisonResult
                  ? formatNumber(
                      comparisonResult.totalPixels,
                      0
                    )
                  : '--'}
              </Text>

              <Text style={styles.pixelInfoText}>
                Tỷ lệ thay đổi:{' '}
                {comparisonResult
                  ? `${formatNumber(
                      comparisonResult.changedPercentage,
                      4
                    )}%`
                  : '--'}
              </Text>
            </View>
          </View>
        </View>

        {/* Đánh giá tổng thể */}
        {comparisonResult && quality && (
          <View style={styles.resultBox}>
            <Text style={styles.resultTitle}>
              KẾT QUẢ ĐÁNH GIÁ
            </Text>

            <Text style={styles.qualityValue}>
              {quality.title}
            </Text>

            <Text style={styles.resultDescription}>
              {quality.description}
            </Text>

            <View style={styles.resultDivider} />

            <Text style={styles.resultDetail}>
              Kích thước phân tích: {comparisonResult.width} ×{' '}
              {comparisonResult.height} px
            </Text>

            <Text style={styles.resultDetail}>
              Pixel không thay đổi:{' '}
              {formatNumber(
                comparisonResult.totalPixels -
                  comparisonResult.changedPixels,
                0
              )}
            </Text>

            <Text style={styles.resultDetail}>
              Pixel thay đổi:{' '}
              {formatNumber(
                comparisonResult.changedPercentage,
                4
              )}%
            </Text>
          </View>
        )}

        {/* Ghi chú */}
        <View style={styles.noteBox}>
          <Text style={styles.noteTitle}>
            LƯU Ý
          </Text>

          <Text style={styles.noteText}>
            Hai ảnh cần có cùng kích thước và nội dung
            tương ứng. Ứng dụng chuyển ảnh sang PNG trước
            khi phân tích. MSE và PSNR được tính trên
            ba kênh màu RGB, không tính kênh Alpha.
          </Text>

          <Text style={styles.noteText}>
            Pixel được xem là thay đổi khi ít nhất một
            trong ba giá trị RGB khác nhau. Kết quả
            PSNR vô hạn (∞ dB) nghĩa là hai ảnh giống
            nhau hoàn toàn về giá trị RGB.
          </Text>
        </View>

        <Text style={styles.footer}>
          SECRETPIX • SECURE YOUR MESSAGE
        </Text>
      </ScrollView>
    </View>
  );
}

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
    marginTop: 25,
  },

  sectionTitle: {
    color: '#60A5FA',
    fontSize: 12,
    fontWeight: 'bold',
    letterSpacing: 1,
    marginBottom: 13,
  },

  imageBox: {
    minHeight: 220,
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
    textAlign: 'center',
  },

  imageDescription: {
    color: '#94A3B8',
    fontSize: 12,
    marginTop: 7,
    textAlign: 'center',
  },

  preview: {
    width: '100%',
    height: 250,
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

  infoBox: {
    backgroundColor: '#172033',
    borderRadius: 12,
    padding: 15,
    marginTop: 10,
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

  compareButton: {
    backgroundColor: '#2563EB',
    padding: 17,
    borderRadius: 13,
    alignItems: 'center',
    marginTop: 30,
  },

  disabledButton: {
    opacity: 0.7,
  },

  loadingRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 10,
  },

  compareButtonText: {
    color: '#FFFFFF',
    fontSize: 15,
    fontWeight: 'bold',
  },

  metricCard: {
    backgroundColor: '#172033',
    borderRadius: 15,
    borderWidth: 1,
    borderColor: '#263449',
    padding: 18,
    marginBottom: 13,
  },

  metricHeader: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
  },

  metricName: {
    color: '#60A5FA',
    fontSize: 20,
    fontWeight: 'bold',
  },

  metricTag: {
    color: '#94A3B8',
    fontSize: 11,
  },

  metricValue: {
    color: '#FFFFFF',
    fontSize: 28,
    fontWeight: 'bold',
    marginTop: 15,
  },

  metricDescription: {
    color: '#94A3B8',
    fontSize: 12,
    lineHeight: 19,
    marginTop: 10,
  },

  pixelInfo: {
    borderTopWidth: 1,
    borderTopColor: '#334155',
    marginTop: 15,
    paddingTop: 12,
    gap: 8,
  },

  pixelInfoText: {
    color: '#CBD5E1',
    fontSize: 12,
  },

  resultBox: {
    backgroundColor: '#172033',
    borderWidth: 1,
    borderColor: '#2563EB',
    borderRadius: 15,
    padding: 18,
    marginTop: 20,
  },

  resultTitle: {
    color: '#60A5FA',
    fontSize: 12,
    fontWeight: 'bold',
    letterSpacing: 1,
  },

  qualityValue: {
    color: '#FFFFFF',
    fontSize: 25,
    fontWeight: 'bold',
    marginTop: 13,
  },

  resultDescription: {
    color: '#CBD5E1',
    fontSize: 13,
    lineHeight: 21,
    marginTop: 8,
  },

  resultDivider: {
    height: 1,
    backgroundColor: '#334155',
    marginVertical: 15,
  },

  resultDetail: {
    color: '#94A3B8',
    fontSize: 12,
    marginBottom: 8,
  },

  noteBox: {
    backgroundColor: '#1E293B',
    borderRadius: 12,
    padding: 16,
    marginTop: 18,
  },

  noteTitle: {
    color: '#FBBF24',
    fontSize: 12,
    fontWeight: 'bold',
    marginBottom: 8,
  },

  noteText: {
    color: '#CBD5E1',
    fontSize: 12,
    lineHeight: 20,
    marginBottom: 8,
  },

  footer: {
    color: '#64748B',
    fontSize: 10,
    textAlign: 'center',
    marginTop: 30,
    letterSpacing: 1,
  },
});
