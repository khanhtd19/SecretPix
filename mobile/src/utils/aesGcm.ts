import { gcm } from '@noble/ciphers/aes';

import { secureRandomBytes } from './secureRandom';

// Expo AES-GCM trước đây dùng IV 12 byte và authentication tag 16 byte.
// Giữ đúng cấu trúc IV || ciphertext || tag để đọc được dữ liệu SPX2/SPX3 cũ.
export const AES_GCM_NONCE_LENGTH = 12;
export const AES_GCM_TAG_LENGTH = 16;

function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  const totalLength = arrays.reduce(
    (total, item) => total + item.length,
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

/** Mã hóa AES-256-GCM và trả về IV || ciphertext || tag. */
export function aesGcmEncrypt(
  plainData: Uint8Array,
  key: Uint8Array
): Uint8Array {
  if (key.length !== 32) {
    throw new Error('AES-256 yêu cầu khóa có độ dài 32 byte.');
  }

  const nonce = secureRandomBytes(AES_GCM_NONCE_LENGTH);
  const encrypted = gcm(key, nonce).encrypt(plainData);

  return concatBytes(nonce, encrypted);
}

/** Giải mã cấu trúc IV || ciphertext || tag của SecretPix. */
export function aesGcmDecrypt(
  encryptedData: Uint8Array,
  key: Uint8Array
): Uint8Array {
  if (key.length !== 32) {
    throw new Error('AES-256 yêu cầu khóa có độ dài 32 byte.');
  }

  const minimumLength = AES_GCM_NONCE_LENGTH + AES_GCM_TAG_LENGTH;

  if (encryptedData.length < minimumLength) {
    throw new Error('Dữ liệu AES-GCM quá ngắn hoặc bị hỏng.');
  }

  const nonce = encryptedData.slice(0, AES_GCM_NONCE_LENGTH);
  const ciphertextAndTag = encryptedData.slice(AES_GCM_NONCE_LENGTH);

  // Noble tự kiểm tra authentication tag và ném lỗi nếu sai khóa
  // hoặc dữ liệu đã bị sửa đổi.
  return gcm(key, nonce).decrypt(ciphertextAndTag);
}
