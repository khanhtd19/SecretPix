
import { aesGcmEncrypt, aesGcmDecrypt } from './aesGcm';
import { secureRandomBytes } from './secureRandom';

import * as SecureStore from 'expo-secure-store';

import { x25519 } from '@noble/curves/ed25519';

import { hkdf } from '@noble/hashes/hkdf';
import { pbkdf2Async } from '@noble/hashes/pbkdf2';
import { sha256 } from '@noble/hashes/sha256';

// =====================================================
// CẤU HÌNH
// =====================================================

const MAGIC = new Uint8Array([83, 80, 88, 51]); // SPX3

const PRIVATE_KEY_STORAGE = 'secretpix_x25519_private_key';

const PRIVATE_KEY_LENGTH = 32;
const PUBLIC_KEY_LENGTH = 32;
const SALT_LENGTH = 16;
const AES_KEY_LENGTH = 32;

const PBKDF2_ITERATIONS = 310000;
const GCM_TAG_LENGTH = 16;

const ENCRYPTED_KEY_LENGTH = 12 + AES_KEY_LENGTH + GCM_TAG_LENGTH;

const HKDF_INFO = new Uint8Array([
  83, 101, 99, 114, 101, 116, 80, 105, 120,
  45, 84, 119, 111, 70, 97, 99, 116, 111,
  114, 45, 75, 101, 121, 45, 86, 49,
]);

// =====================================================
// CÁC HÀM XỬ LÝ BYTE
// =====================================================

function utf8Encode(value: string): Uint8Array {
  const encoded = encodeURIComponent(value);
  const result: number[] = [];

  for (let i = 0; i < encoded.length;) {
    if (encoded[i] === '%') {
      result.push(
        parseInt(encoded.slice(i + 1, i + 3), 16)
      );

      i += 3;
    } else {
      result.push(encoded.charCodeAt(i));
      i++;
    }
  }

  return new Uint8Array(result);
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((byte) => byte.toString(16).padStart(2, '0'))
    .join('');
}

function hexToBytes(hex: string): Uint8Array {
  if (
    !/^[0-9a-fA-F]+$/.test(hex) ||
    hex.length % 2 !== 0
  ) {
    throw new Error('Dữ liệu khóa không hợp lệ.');
  }

  const result = new Uint8Array(hex.length / 2);

  for (let i = 0; i < result.length; i++) {
    result[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }

  return result;
}

function concatBytes(...arrays: Uint8Array[]): Uint8Array {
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

function writeUint32(value: number): Uint8Array {
  return new Uint8Array([
    (value >>> 24) & 255,
    (value >>> 16) & 255,
    (value >>> 8) & 255,
    value & 255,
  ]);
}

function readUint32(
  data: Uint8Array,
  offset: number
): number {
  if (offset < 0 || offset + 4 > data.length) {
    throw new Error('Dữ liệu mã hóa bị thiếu.');
  }

  return (
    data[offset] * 0x1000000 +
    data[offset + 1] * 0x10000 +
    data[offset + 2] * 0x100 +
    data[offset + 3]
  );
}

function equalBytes(
  a: Uint8Array,
  b: Uint8Array
): boolean {
  if (a.length !== b.length) {
    return false;
  }

  let difference = 0;

  for (let i = 0; i < a.length; i++) {
    difference |= a[i] ^ b[i];
  }

  return difference === 0;
}

// =====================================================
// QUẢN LÝ CẶP KHÓA X25519
// =====================================================

export async function hasRecipientKeyPair(): Promise<boolean> {
  const privateKey = await SecureStore.getItemAsync(
    PRIVATE_KEY_STORAGE
  );

  return privateKey !== null;
}

// Tạo cặp khóa cho người nhận và lưu Private Key
// trực tiếp vào vùng lưu trữ bảo mật của thiết bị.
export async function createRecipientKeyPair(): Promise<{
  publicKey: string;
}> {
  const available = await SecureStore.isAvailableAsync();

  if (!available) {
    throw new Error(
      'Thiết bị không hỗ trợ lưu trữ khóa bảo mật.'
    );
  }

  const existing = await hasRecipientKeyPair();

  if (existing) {
    throw new Error(
      'Thiết bị đã có cặp khóa. Không tạo khóa mới để tránh mất quyền giải mã dữ liệu cũ.'
    );
  }

  const privateKey = await secureRandomBytes(
    PRIVATE_KEY_LENGTH
  );

  const publicKey = x25519.getPublicKey(privateKey);

  if (
    privateKey.length !== PRIVATE_KEY_LENGTH ||
    publicKey.length !== PUBLIC_KEY_LENGTH
  ) {
    throw new Error('Không thể tạo cặp khóa hợp lệ.');
  }

  await SecureStore.setItemAsync(
    PRIVATE_KEY_STORAGE,
    bytesToHex(privateKey)
  );

  return {
    publicKey: bytesToHex(publicKey),
  };
}

// Lấy Public Key từ Private Key đang lưu trên máy.
export async function getMyPublicKey(): Promise<string> {
  const privateKeyHex = await SecureStore.getItemAsync(
    PRIVATE_KEY_STORAGE
  );

  if (!privateKeyHex) {
    throw new Error(
      'Chưa có khóa riêng. Hãy tạo cặp khóa trước.'
    );
  }

  const privateKey = hexToBytes(privateKeyHex);

  if (privateKey.length !== PRIVATE_KEY_LENGTH) {
    throw new Error('Private Key không hợp lệ.');
  }

  const publicKey = x25519.getPublicKey(privateKey);

  return bytesToHex(publicKey);
}

// Xóa cặp khóa trên thiết bị.
// Chỉ gọi khi người dùng thực sự muốn xóa khóa.
export async function deleteRecipientKeyPair(): Promise<void> {
  await SecureStore.deleteItemAsync(PRIVATE_KEY_STORAGE);
}

// =====================================================
// AES-256-GCM
// =====================================================

// Mã hóa dữ liệu byte bằng AES-256-GCM.
// Định dạng giữ nguyên: IV || ciphertext || authentication tag.
async function encryptAES(
  data: Uint8Array,
  keyBytes: Uint8Array
): Promise<Uint8Array> {
  return aesGcmEncrypt(data, keyBytes);
}

// Giải mã dữ liệu byte bằng AES-256-GCM.
async function decryptAES(
  encryptedData: Uint8Array,
  keyBytes: Uint8Array
): Promise<Uint8Array> {
  return aesGcmDecrypt(encryptedData, keyBytes);
}

// =====================================================
// TẠO KHÓA TỪ HAI YẾU TỐ
// =====================================================

// Kết hợp:
// 1. Shared Secret từ X25519.
// 2. Khóa dẫn xuất từ mật khẩu PBKDF2.
// Sau đó dùng HKDF tạo khóa AES bảo vệ Data Key.
async function deriveWrappingKey(
  password: string,
  sharedSecret: Uint8Array,
  salt: Uint8Array
): Promise<Uint8Array> {
  if (!password.trim()) {
    throw new Error('Vui lòng nhập mật khẩu.');
  }

  const passwordKey = await pbkdf2Async(
    sha256,
    utf8Encode(password),
    salt,
    {
      c: PBKDF2_ITERATIONS,
      dkLen: 32,
    }
  );

  const combinedSecret = concatBytes(
    sharedSecret,
    passwordKey
  );

  return hkdf(
    sha256,
    combinedSecret,
    salt,
    HKDF_INFO,
    AES_KEY_LENGTH
  );
}

// =====================================================
// MÃ HÓA HAI LỚP
// =====================================================

// Nhận dữ liệu byte để hỗ trợ cả văn bản và file.
export async function encryptTwoFactor(
  plainData: Uint8Array,
  password: string,
  recipientPublicKeyHex: string
): Promise<Uint8Array> {
  if (!plainData || plainData.length === 0) {
    throw new Error('Không có dữ liệu cần mã hóa.');
  }

  if (!password.trim()) {
    throw new Error('Vui lòng nhập mật khẩu.');
  }

  const recipientPublicKey = hexToBytes(
    recipientPublicKeyHex
  );

  if (recipientPublicKey.length !== PUBLIC_KEY_LENGTH) {
    throw new Error('Public Key của người nhận không hợp lệ.');
  }

  // Tạo khóa tạm thời cho người gửi.
  const ephemeralPrivateKey = await secureRandomBytes(
    PRIVATE_KEY_LENGTH
  );

  const ephemeralPublicKey = x25519.getPublicKey(
    ephemeralPrivateKey
  );

  // Tạo Shared Secret bằng X25519.
  const sharedSecret = x25519.getSharedSecret(
    ephemeralPrivateKey,
    recipientPublicKey
  );

  // Salt riêng cho việc dẫn xuất khóa từ mật khẩu.
  const salt = await secureRandomBytes(SALT_LENGTH);

  // Kết hợp mật khẩu và Shared Secret.
  const wrappingKey = await deriveWrappingKey(
    password,
    sharedSecret,
    salt
  );

  // Tạo Data Key ngẫu nhiên để mã hóa nội dung.
  const dataKey = await secureRandomBytes(
    AES_KEY_LENGTH
  );

  // Lớp mã hóa thứ nhất: mã hóa nội dung.
  const encryptedPayload = await encryptAES(
    plainData,
    dataKey
  );

  // Lớp bảo vệ thứ hai:
  // mã hóa Data Key bằng khóa dẫn xuất từ hai yếu tố.
  const encryptedDataKey = await encryptAES(
    dataKey,
    wrappingKey
  );

  // Cấu trúc SPX3:
  //
  // 4 byte  : MAGIC
  // 32 byte : Ephemeral Public Key
  // 16 byte : Salt
  // 4 byte  : Độ dài encryptedPayload
  // 4 byte  : Độ dài encryptedDataKey
  // N byte  : encryptedPayload
  // 60 byte : encryptedDataKey

  const header = concatBytes(
    MAGIC,
    ephemeralPublicKey,
    salt,
    writeUint32(encryptedPayload.length),
    writeUint32(encryptedDataKey.length)
  );

  return concatBytes(
    header,
    encryptedPayload,
    encryptedDataKey
  );
}

// =====================================================
// GIẢI MÃ HAI LỚP
// =====================================================

export async function decryptTwoFactor(
  encryptedData: Uint8Array,
  password: string
): Promise<Uint8Array> {
  if (!encryptedData || encryptedData.length < 120) {
    throw new Error('Dữ liệu mã hóa quá ngắn.');
  }

  if (!password.trim()) {
    throw new Error('Vui lòng nhập mật khẩu.');
  }

  // Kiểm tra MAGIC SPX3.
  if (!equalBytes(
    encryptedData.slice(0, 4),
    MAGIC
  )) {
    throw new Error(
      'Không tìm thấy dữ liệu SecretPix hai lớp.'
    );
  }

  const headerLength = 60;

  const ephemeralPublicKey = encryptedData.slice(
    4,
    4 + PUBLIC_KEY_LENGTH
  );

  const salt = encryptedData.slice(
    36,
    36 + SALT_LENGTH
  );

  const payloadLength = readUint32(
    encryptedData,
    52
  );

  const encryptedKeyLength = readUint32(
    encryptedData,
    56
  );

  if (
    payloadLength < 28 ||
    encryptedKeyLength !== ENCRYPTED_KEY_LENGTH
  ) {
    throw new Error(
      'Cấu trúc dữ liệu mã hóa không hợp lệ.'
    );
  }

  if (
    payloadLength >
    encryptedData.length - headerLength - encryptedKeyLength
  ) {
    throw new Error(
      'Dữ liệu bị thiếu hoặc đã bị thay đổi.'
    );
  }

  if (
    encryptedData.length !==
    headerLength + payloadLength + encryptedKeyLength
  ) {
    throw new Error(
      'Kích thước dữ liệu không hợp lệ.'
    );
  }

  // Lấy Private Key của người nhận.
  const privateKeyHex = await SecureStore.getItemAsync(
    PRIVATE_KEY_STORAGE
  );

  if (!privateKeyHex) {
    throw new Error(
      'Thiết bị không có Private Key của người nhận.'
    );
  }

  const privateKey = hexToBytes(privateKeyHex);

  if (privateKey.length !== PRIVATE_KEY_LENGTH) {
    throw new Error('Private Key không hợp lệ.');
  }

  // Mở khóa thứ hai bằng X25519.
  const sharedSecret = x25519.getSharedSecret(
    privateKey,
    ephemeralPublicKey
  );

  // Kết hợp Shared Secret và mật khẩu.
  const wrappingKey = await deriveWrappingKey(
    password,
    sharedSecret,
    salt
  );

  const encryptedPayload = encryptedData.slice(
    headerLength,
    headerLength + payloadLength
  );

  const encryptedDataKey = encryptedData.slice(
    headerLength + payloadLength
  );

  try {
    // Mở lớp bảo vệ Data Key.
    const dataKey = await decryptAES(
      encryptedDataKey,
      wrappingKey
    );

    if (dataKey.length !== AES_KEY_LENGTH) {
      throw new Error('Data Key không hợp lệ.');
    }

    // Mở lớp mã hóa nội dung.
    return await decryptAES(
      encryptedPayload,
      dataKey
    );
  } catch {
    throw new Error(
      'Không thể giải mã. Hãy kiểm tra mật khẩu, Private Key hoặc tính toàn vẹn của dữ liệu.'
    );
  }
}
