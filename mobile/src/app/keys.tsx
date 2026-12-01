
import { useEffect, useState } from 'react';

import {
  View,
  Text,
  StyleSheet,
  ScrollView,
  Pressable,
  ActivityIndicator,
  Alert,
} from 'react-native';

import { SafeAreaView } from 'react-native-safe-area-context';
import { useRouter } from 'expo-router';

import * as Clipboard from 'expo-clipboard';
import QRCode from 'react-native-qrcode-svg';

import {
  createRecipientKeyPair,
  getMyPublicKey,
} from '../utils/twoFactorEncryption';

export default function KeysScreen() {
  const router = useRouter();

  const [publicKey, setPublicKey] = useState('');
  const [loading, setLoading] = useState(true);
  const [creating, setCreating] = useState(false);

  // Lấy Public Key đã tồn tại trên thiết bị
  useEffect(() => {
    loadPublicKey();
  }, []);

  async function loadPublicKey() {
    try {
      setLoading(true);

      const key = await getMyPublicKey();

      setPublicKey(key);
    } catch (error) {
      console.log('Chưa lấy được Public Key:', error);
      setPublicKey('');
    } finally {
      setLoading(false);
    }
  }

  // Tạo cặp khóa mới khi người dùng yêu cầu
  async function handleCreateKey() {
    try {
      setCreating(true);

      const result = await createRecipientKeyPair();

      setPublicKey(result.publicKey);

      Alert.alert(
        'Thành công',
        'Cặp khóa đã được tạo và lưu trên thiết bị.'
      );
    } catch (error) {
      console.error(error);

      Alert.alert(
        'Lỗi',
        'Không thể tạo cặp khóa. Vui lòng thử lại.'
      );
    } finally {
      setCreating(false);
    }
  }

  // Sao chép Public Key
  async function handleCopyKey() {
    try {
      await Clipboard.setStringAsync(publicKey);

      Alert.alert(
        'Đã sao chép',
        'Public Key đã được sao chép vào bộ nhớ tạm.'
      );
    } catch (error) {
      Alert.alert('Lỗi', 'Không thể sao chép Public Key.');
    }
  }

  return (
    <SafeAreaView style={styles.container}>
      <ScrollView contentContainerStyle={styles.content}>
        <Pressable
          style={styles.backButton}
          onPress={() => router.back()}
        >
          <Text style={styles.backText}>‹ Quay lại</Text>
        </Pressable>

        <Text style={styles.title}>Quản lý khóa</Text>

        <Text style={styles.subtitle}>
          Quản lý khóa bảo mật X25519 của SecretPix
        </Text>

        {loading ? (
          <View style={styles.loadingBox}>
            <ActivityIndicator size="large" color="#38BDF8" />
            <Text style={styles.infoText}>
              Đang kiểm tra khóa...
            </Text>
          </View>
        ) : publicKey ? (
          <>
            <View style={styles.statusBox}>
              <Text style={styles.statusTitle}>
                ✓ Đã có cặp khóa
              </Text>

              <Text style={styles.statusDescription}>
                Private Key đang được lưu an toàn trên thiết bị.
              </Text>
            </View>

            <View style={styles.card}>
              <Text style={styles.cardTitle}>Public Key</Text>

              <Text selectable style={styles.keyText}>
                {publicKey}
              </Text>

              <Pressable
                style={styles.copyButton}
                onPress={handleCopyKey}
              >
                <Text style={styles.buttonText}>
                  Sao chép Public Key
                </Text>
              </Pressable>
            </View>

            <View style={styles.card}>
              <Text style={styles.cardTitle}>
                Mã QR Public Key
              </Text>

              <Text style={styles.infoText}>
                Người nhận có thể quét mã QR này để lấy Public Key.
              </Text>

              <View style={styles.qrContainer}>
                <QRCode
                  value={publicKey}
                  size={210}
                  color="#0F172A"
                  backgroundColor="#FFFFFF"
                />
              </View>
            </View>

            <View style={styles.warningBox}>
              <Text style={styles.warningTitle}>
                Lưu ý bảo mật
              </Text>

              <Text style={styles.warningText}>
                Chỉ chia sẻ Public Key. Không chia sẻ Private Key
                cho bất kỳ ai.
              </Text>
            </View>
          </>
        ) : (
          <View style={styles.card}>
            <Text style={styles.cardTitle}>
              Chưa có cặp khóa
            </Text>

            <Text style={styles.infoText}>
              Tạo cặp khóa X25519 để sử dụng tính năng mã hóa
              hai lớp của SecretPix.
            </Text>

            <Pressable
              style={styles.createButton}
              onPress={handleCreateKey}
              disabled={creating}
            >
              {creating ? (
                <ActivityIndicator color="#FFFFFF" />
              ) : (
                <Text style={styles.buttonText}>
                  Tạo cặp khóa
                </Text>
              )}
            </Pressable>
          </View>
        )}
      </ScrollView>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  container: {
    flex: 1,
    backgroundColor: '#071426',
  },

  content: {
    padding: 20,
    paddingBottom: 40,
  },

  backButton: {
    marginBottom: 25,
  },

  backText: {
    color: '#38BDF8',
    fontSize: 16,
  },

  title: {
    color: '#FFFFFF',
    fontSize: 28,
    fontWeight: 'bold',
    marginBottom: 8,
  },

  subtitle: {
    color: '#94A3B8',
    fontSize: 14,
    marginBottom: 25,
  },

  loadingBox: {
    alignItems: 'center',
    padding: 35,
  },

  card: {
    backgroundColor: '#10243D',
    padding: 18,
    borderRadius: 16,
    marginBottom: 18,
    borderWidth: 1,
    borderColor: '#1E3A5F',
  },

  cardTitle: {
    color: '#FFFFFF',
    fontSize: 18,
    fontWeight: 'bold',
    marginBottom: 14,
  },

  keyText: {
    color: '#7DD3FC',
    fontSize: 13,
    lineHeight: 22,
    backgroundColor: '#071426',
    padding: 12,
    borderRadius: 8,
    overflow: 'hidden',
  },

  infoText: {
    color: '#94A3B8',
    fontSize: 14,
    lineHeight: 22,
    marginBottom: 15,
  },

  statusBox: {
    backgroundColor: '#123B38',
    borderColor: '#0F766E',
    borderWidth: 1,
    padding: 16,
    borderRadius: 12,
    marginBottom: 18,
  },

  statusTitle: {
    color: '#5EEAD4',
    fontSize: 17,
    fontWeight: 'bold',
    marginBottom: 6,
  },

  statusDescription: {
    color: '#CCFBF1',
    fontSize: 13,
  },

  copyButton: {
    backgroundColor: '#0369A1',
    padding: 14,
    borderRadius: 10,
    alignItems: 'center',
    marginTop: 15,
  },

  createButton: {
    backgroundColor: '#0284C7',
    padding: 15,
    borderRadius: 10,
    alignItems: 'center',
    marginTop: 10,
  },

  buttonText: {
    color: '#FFFFFF',
    fontSize: 15,
    fontWeight: 'bold',
  },

  qrContainer: {
    backgroundColor: '#FFFFFF',
    padding: 18,
    borderRadius: 12,
    alignSelf: 'center',
    marginTop: 12,
  },

  warningBox: {
    backgroundColor: '#422B1B',
    borderColor: '#92400E',
    borderWidth: 1,
    padding: 15,
    borderRadius: 12,
  },

  warningTitle: {
    color: '#FBBF24',
    fontWeight: 'bold',
    fontSize: 15,
    marginBottom: 6,
  },

  warningText: {
    color: '#FDE68A',
    fontSize: 13,
    lineHeight: 21,
  },
});
