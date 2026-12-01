
import { useState } from 'react';
import { useRouter } from 'expo-router';
import {
  View,
  Text,
  StyleSheet,
  ScrollView,
  Pressable,
  SafeAreaView,
} from 'react-native';
import { StatusBar } from 'expo-status-bar';
import { secureRandomBytes } from '../utils/secureRandom';

export default function HomeScreen() {
  const router = useRouter();
  const [cryptoStatus, setCryptoStatus] = useState('');

  const checkCrypto = () => {
    try {
      const testBytes = secureRandomBytes(32);
      const hasRandomValue = testBytes.some(
        (value: number) => value !== 0
      );

      if (!hasRandomValue) {
        setCryptoStatus('Không thể xác nhận nguồn ngẫu nhiên hoạt động.');
        return;
      }

      setCryptoStatus(
        'Nguồn ngẫu nhiên bảo mật đã tạo thành công 32 byte từ hệ điều hành.'
      );
    } catch (error) {
      setCryptoStatus(
        `Kiểm tra thất bại: ${
          error instanceof Error ? error.message : String(error)
        }`
      );
    }
  };

  return (
    <SafeAreaView style={styles.container}>
      <StatusBar style="light" />

      <ScrollView contentContainerStyle={styles.content}>
        {/* Logo và tên ứng dụng */}
        <View style={styles.header}>
          <View style={styles.logo}>
            <Text style={styles.logoText}>S</Text>
          </View>

          <View>
            <Text style={styles.appName}>SecretPix</Text>
            <Text style={styles.subtitle}>
              IMAGE STEGANOGRAPHY
            </Text>
          </View>
        </View>

        {/* Giới thiệu */}
        <View style={styles.hero}>
          <Text style={styles.tag}>
            SECURE YOUR MESSAGE
          </Text>

          <Text style={styles.heroTitle}>
            Giấu tin bí mật{'\n'}
            trong hình ảnh
          </Text>

          <Text style={styles.description}>
            Bảo vệ thông điệp bằng công nghệ giấu tin
            và mã hóa dữ liệu.
          </Text>
        </View>

        {/* Các chức năng */}
        <Text style={styles.sectionTitle}>
          CHỨC NĂNG CHÍNH
        </Text>

        {/* Giấu tin */}
        <Pressable
          style={({ pressed }) => [
            styles.featureCard,
            pressed && styles.cardPressed,
          ]}
          onPress={() => router.push('/hide' as any)}
        >
          <Text style={styles.featureIcon}>🔐</Text>

          <View style={styles.featureInfo}>
            <Text style={styles.featureTitle}>
              Giấu thông điệp
            </Text>

            <Text style={styles.featureDescription}>
              Nhúng nội dung bí mật vào hình ảnh.
            </Text>
          </View>

          <Text style={styles.arrow}>›</Text>
        </Pressable>

        {/* Khôi phục */}
        <Pressable
          style={({ pressed }) => [
            styles.featureCard,
            pressed && styles.cardPressed,
          ]}
          onPress={() => router.push('/extract' as any)}
        >
          <Text style={styles.featureIcon}>🔎</Text>

          <View style={styles.featureInfo}>
            <Text style={styles.featureTitle}>
              Khôi phục thông điệp
            </Text>

            <Text style={styles.featureDescription}>
              Trích xuất nội dung từ ảnh đã giấu tin.
            </Text>
          </View>

          <Text style={styles.arrow}>›</Text>
        </Pressable>

        {/* So sánh ảnh */}
        <Pressable
          style={({ pressed }) => [
            styles.featureCard,
            pressed && styles.cardPressed,
          ]}
          onPress={() => router.push('/compare' as any)}
        >
          <Text style={styles.featureIcon}>🖼️</Text>

          <View style={styles.featureInfo}>
            <Text style={styles.featureTitle}>
              So sánh hình ảnh
            </Text>

            <Text style={styles.featureDescription}>
              Đánh giá sự thay đổi trước và sau khi giấu tin.
            </Text>
          </View>

          <Text style={styles.arrow}>›</Text>
        </Pressable>

        {/* Quản lý khóa */}
        <Pressable
          style={({ pressed }) => [
            styles.featureCard,
            pressed && styles.cardPressed,
          ]}
          onPress={() => router.push('/keys' as any)}
        >
          <Text style={styles.featureIcon}>🔑</Text>

          <View style={styles.featureInfo}>
            <Text style={styles.featureTitle}>
              Quản lý khóa
            </Text>

            <Text style={styles.featureDescription}>
              Tạo, xem và chia sẻ Public Key bằng mã QR.
            </Text>
          </View>

          <Text style={styles.arrow}>›</Text>
        </Pressable>

        {/* Kiểm tra RNG */}
        <View style={styles.cryptoCard}>
          <Text style={styles.cryptoTitle}>
            KIỂM TRA MÔI TRƯỜNG BẢO MẬT
          </Text>

          <Text style={styles.cryptoDescription}>
            Kiểm tra module tạo số ngẫu nhiên an toàn của thiết bị.
          </Text>

          <Pressable
            style={({ pressed }) => [
              styles.cryptoButton,
              pressed && styles.cardPressed,
            ]}
            onPress={checkCrypto}
          >
            <Text style={styles.cryptoButtonText}>
              Kiểm tra RNG bảo mật
            </Text>
          </Pressable>

          {cryptoStatus !== '' && (
            <Text style={styles.cryptoResult}>
              {cryptoStatus}
            </Text>
          )}
        </View>

        {/* Thông tin */}
        <View style={styles.footer}>
          <Text style={styles.footerTitle}>
            SECRETPIX SECURITY
          </Text>

          <Text style={styles.footerText}>
            LSB Steganography • AES Encryption
          </Text>

          <Text style={styles.footerText}>
            Phiên bản 1.0.0
          </Text>
        </View>
      </ScrollView>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  container: {
    flex: 1,
    backgroundColor: '#0B1120',
  },

  content: {
    padding: 22,
    paddingBottom: 40,
  },

  header: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 12,
    marginTop: 15,
    marginBottom: 35,
  },

  logo: {
    width: 48,
    height: 48,
    borderRadius: 14,
    backgroundColor: '#2563EB',
    alignItems: 'center',
    justifyContent: 'center',
  },

  logoText: {
    color: '#FFFFFF',
    fontSize: 27,
    fontWeight: 'bold',
  },

  appName: {
    color: '#FFFFFF',
    fontSize: 23,
    fontWeight: 'bold',
  },

  subtitle: {
    color: '#60A5FA',
    fontSize: 10,
    letterSpacing: 2,
  },

  hero: {
    backgroundColor: '#172554',
    padding: 23,
    borderRadius: 20,
    marginBottom: 30,
  },

  tag: {
    color: '#60A5FA',
    fontSize: 11,
    fontWeight: 'bold',
    letterSpacing: 1.5,
    marginBottom: 14,
  },

  heroTitle: {
    color: '#FFFFFF',
    fontSize: 29,
    fontWeight: 'bold',
    lineHeight: 39,
  },

  description: {
    color: '#BFDBFE',
    fontSize: 14,
    lineHeight: 23,
    marginTop: 12,
  },

  sectionTitle: {
    color: '#94A3B8',
    fontSize: 12,
    fontWeight: 'bold',
    letterSpacing: 1.5,
    marginBottom: 15,
  },

  featureCard: {
    backgroundColor: '#172033',
    borderRadius: 16,
    padding: 17,
    flexDirection: 'row',
    alignItems: 'center',
    marginBottom: 13,
    borderWidth: 1,
    borderColor: '#263449',
  },

  cardPressed: {
    opacity: 0.7,
    transform: [{ scale: 0.98 }],
  },

  featureIcon: {
    fontSize: 27,
    marginRight: 14,
  },

  featureInfo: {
    flex: 1,
  },

  featureTitle: {
    color: '#FFFFFF',
    fontSize: 15,
    fontWeight: 'bold',
  },

  featureDescription: {
    color: '#94A3B8',
    fontSize: 12,
    marginTop: 6,
    lineHeight: 18,
  },

  arrow: {
    color: '#60A5FA',
    fontSize: 30,
    marginLeft: 8,
  },

  cryptoCard: {
    backgroundColor: '#172033',
    borderRadius: 16,
    padding: 18,
    marginTop: 18,
    borderWidth: 1,
    borderColor: '#334155',
  },

  cryptoTitle: {
    color: '#60A5FA',
    fontSize: 12,
    fontWeight: 'bold',
    letterSpacing: 1,
  },

  cryptoDescription: {
    color: '#94A3B8',
    fontSize: 12,
    lineHeight: 19,
    marginTop: 9,
  },

  cryptoButton: {
    backgroundColor: '#2563EB',
    padding: 13,
    borderRadius: 10,
    alignItems: 'center',
    marginTop: 15,
  },

  cryptoButtonText: {
    color: '#FFFFFF',
    fontSize: 13,
    fontWeight: 'bold',
  },

  cryptoResult: {
    color: '#BFDBFE',
    fontSize: 12,
    lineHeight: 19,
    marginTop: 13,
  },

  footer: {
    alignItems: 'center',
    marginTop: 30,
    gap: 7,
  },

  footerTitle: {
    color: '#60A5FA',
    fontWeight: 'bold',
    letterSpacing: 2,
  },

  footerText: {
    color: '#64748B',
    fontSize: 11,
  },
});
