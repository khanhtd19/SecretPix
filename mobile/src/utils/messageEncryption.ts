import { aesGcmEncrypt, aesGcmDecrypt } from './aesGcm';
import { secureRandomBytes } from './secureRandom';

import { pbkdf2Async } from '@noble/hashes/pbkdf2';
import { sha256 } from '@noble/hashes/sha256';

// ======================================================
// CẤU HÌNH MÃ HÓA
// ======================================================

// 32 byte = 256 bit, sử dụng AES-256.
const AES_KEY_LENGTH = 32;

// Salt 16 byte được tạo ngẫu nhiên cho mỗi lần mã hóa.
const SALT_LENGTH = 16;

// Số vòng lặp PBKDF2.
// Dùng bản bất đồng bộ để tránh khóa giao diện quá lâu.
const PBKDF2_ITERATIONS = 310_000;

// Tiền tố nhận diện dữ liệu đã mã hóa của SecretPix.
const ENCRYPTED_PREFIX = 'SPX2';

// Bảng ký tự Base64.
const BASE64_ALPHABET =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

// ======================================================
// CHUYỂN ĐỔI UTF-8
// ======================================================

// Chuyển chuỗi thành dữ liệu UTF-8.
function utf8Encode(value: string): Uint8Array {
  const encoded = encodeURIComponent(value);
  const bytes: number[] = [];

  for (let i = 0; i < encoded.length;) {
    if (encoded[i] === '%') {
      const byte = parseInt(
        encoded.slice(i + 1, i + 3),
        16
      );

      if (Number.isNaN(byte)) {
        throw new Error(
          'Không thể chuyển nội dung sang UTF-8.'
        );
      }

      bytes.push(byte);
      i += 3;
    } else {
      bytes.push(encoded.charCodeAt(i));
      i++;
    }
  }

  return new Uint8Array(bytes);
}

// Chuyển dữ liệu UTF-8 thành chuỗi.
function utf8Decode(bytes: Uint8Array): string {
  let encoded = '';

  for (const byte of bytes) {
    encoded +=
      '%' +
      byte.toString(16).padStart(2, '0');
  }

  try {
    return decodeURIComponent(encoded);
  } catch {
    throw new Error(
      'Dữ liệu sau giải mã không phải UTF-8 hợp lệ.'
    );
  }
}

// ======================================================
// CHUYỂN ĐỔI HEX
// ======================================================

// Chuyển Uint8Array thành chuỗi HEX.
function bytesToHex(bytes: Uint8Array): string {
  let result = '';

  for (const byte of bytes) {
    result += byte.toString(16).padStart(2, '0');
  }

  return result;
}

// Chuyển chuỗi HEX thành Uint8Array.
function hexToBytes(value: string): Uint8Array {
  if (
    value.length === 0 ||
    value.length % 2 !== 0 ||
    !/^[0-9a-fA-F]+$/.test(value)
  ) {
    throw new Error(
      'Phần Salt của dữ liệu mã hóa không hợp lệ.'
    );
  }

  const bytes = new Uint8Array(value.length / 2);

  for (let i = 0; i < value.length; i += 2) {
    bytes[i / 2] = parseInt(
      value.slice(i, i + 2),
      16
    );
  }

  return bytes;
}

// ======================================================
// CHUYỂN ĐỔI BASE64
// ======================================================

// Chuyển Uint8Array thành chuỗi Base64.
function bytesToBase64(bytes: Uint8Array): string {
  let result = '';

  for (let i = 0; i < bytes.length; i += 3) {
    const byte1 = bytes[i];
    const byte2 =
      i + 1 < bytes.length ? bytes[i + 1] : 0;
    const byte3 =
      i + 2 < bytes.length ? bytes[i + 2] : 0;

    const value =
      (byte1 << 16) |
      (byte2 << 8) |
      byte3;

    result += BASE64_ALPHABET[
      (value >> 18) & 63
    ];

    result += BASE64_ALPHABET[
      (value >> 12) & 63
    ];

    result +=
      i + 1 < bytes.length
        ? BASE64_ALPHABET[(value >> 6) & 63]
        : '=';

    result +=
      i + 2 < bytes.length
        ? BASE64_ALPHABET[value & 63]
        : '=';
  }

  return result;
}

// Chuyển chuỗi Base64 thành Uint8Array.
function base64ToBytes(value: string): Uint8Array {
  const clean = value.replace(/\s/g, '');

  if (
    clean.length === 0 ||
    clean.length % 4 !== 0 ||
    !/^[A-Za-z0-9+/]*={0,2}$/.test(clean)
  ) {
    throw new Error(
      'Dữ liệu Base64 không hợp lệ.'
    );
  }

  const padding = clean.endsWith('==')
    ? 2
    : clean.endsWith('=')
      ? 1
      : 0;

  const outputLength =
    (clean.length / 4) * 3 - padding;

  const output = new Uint8Array(outputLength);

  let outputIndex = 0;

  for (let i = 0; i < clean.length; i += 4) {
    const a = BASE64_ALPHABET.indexOf(clean[i]);
    const b = BASE64_ALPHABET.indexOf(clean[i + 1]);

    const c =
      clean[i + 2] === '='
        ? 0
        : BASE64_ALPHABET.indexOf(clean[i + 2]);

    const d =
      clean[i + 3] === '='
        ? 0
        : BASE64_ALPHABET.indexOf(clean[i + 3]);

    if (a < 0 || b < 0 || c < 0 || d < 0) {
      throw new Error(
        'Dữ liệu Base64 bị lỗi.'
      );
    }

    const combined =
      (a << 18) |
      (b << 12) |
      (c << 6) |
      d;

    if (outputIndex < output.length) {
      output[outputIndex++] =
        (combined >> 16) & 255;
    }

    if (outputIndex < output.length) {
      output[outputIndex++] =
        (combined >> 8) & 255;
    }

    if (outputIndex < output.length) {
      output[outputIndex++] =
        combined & 255;
    }
  }

  return output;
}

// ======================================================
// TẠO KHÓA AES-256 TỪ MẬT KHẨU
// ======================================================

async function deriveEncryptionKey(
  password: string,
  salt: Uint8Array
): Promise<Uint8Array> {
  if (!password || password.length < 8) {
    throw new Error(
      'Mật khẩu phải có ít nhất 8 ký tự.'
    );
  }

  // Sử dụng PBKDF2-HMAC-SHA256 để tạo khóa 256 bit.
  const derivedKey = await pbkdf2Async(
    sha256,
    utf8Encode(password),
    salt,
    {
      c: PBKDF2_ITERATIONS,
      dkLen: AES_KEY_LENGTH,
    }
  );

  // Trả về khóa 32 byte để Noble AES-GCM sử dụng trực tiếp.
  return derivedKey;
}

// ======================================================
// KIỂM TRA DỮ LIỆU ĐÃ MÃ HÓA
// ======================================================

// Kiểm tra thông điệp có phải định dạng AES của SecretPix không.
export function isEncryptedMessage(
  value: string
): boolean {
  return value.startsWith(`${ENCRYPTED_PREFIX}:`);
}

// ======================================================
// MÃ HÓA THÔNG ĐIỆP AES-256-GCM
// ======================================================

export async function encryptMessage(
  message: string,
  password: string
): Promise<string> {
  if (!message.trim()) {
    throw new Error(
      'Thông điệp không được để trống.'
    );
  }

  if (!password || password.length < 8) {
    throw new Error(
      'Mật khẩu phải có ít nhất 8 ký tự.'
    );
  }

  // Bước 1: Tạo Salt ngẫu nhiên 16 byte.
  // Mỗi lần mã hóa sẽ có Salt khác nhau.
  const salt = secureRandomBytes(SALT_LENGTH);

  // Bước 2: Tạo khóa AES-256 từ mật khẩu và Salt.
  const encryptionKey = await deriveEncryptionKey(
    password,
    salt
  );

  // Bước 3: Chuyển thông điệp thành dữ liệu UTF-8.
  const plaintextBytes = utf8Encode(message);

  // Bước 4: Mã hóa bằng AES-256-GCM của Noble.
  // Dữ liệu đầu ra vẫn theo cấu trúc IV || ciphertext || tag.
  const combinedBytes = aesGcmEncrypt(
    plaintextBytes,
    encryptionKey
  );

  // Bước 6: Đóng gói dữ liệu.
  // Cấu trúc:
  // SPX2:SALT_HEX:CIPHERTEXT_BASE64
  const envelope = [
    ENCRYPTED_PREFIX,
    bytesToHex(salt),
    bytesToBase64(combinedBytes),
  ].join(':');

  return envelope;
}

// ======================================================
// GIẢI MÃ THÔNG ĐIỆP AES-256-GCM
// ======================================================

export async function decryptMessage(
  encryptedMessage: string,
  password: string
): Promise<string> {
  if (!encryptedMessage) {
    throw new Error(
      'Không có dữ liệu để giải mã.'
    );
  }

  if (!password || password.length < 8) {
    throw new Error(
      'Mật khẩu phải có ít nhất 8 ký tự.'
    );
  }

  // Bước 1: Tách cấu trúc dữ liệu.
  const parts = encryptedMessage.split(':');

  if (
    parts.length !== 3 ||
    parts[0] !== ENCRYPTED_PREFIX
  ) {
    throw new Error(
      'Định dạng thông điệp mã hóa không hợp lệ.'
    );
  }

  const saltHex = parts[1];
  const encryptedBase64 = parts[2];

  // Bước 2: Khôi phục Salt.
  const salt = hexToBytes(saltHex);

  if (salt.length !== SALT_LENGTH) {
    throw new Error(
      'Salt của thông điệp không hợp lệ.'
    );
  }

  // Bước 3: Khôi phục dữ liệu đã mã hóa.
  const combinedBytes =
    base64ToBytes(encryptedBase64);

  if (combinedBytes.length < 28) {
    throw new Error(
      'Dữ liệu mã hóa quá ngắn hoặc bị hỏng.'
    );
  }

  // Bước 4: Tạo lại khóa AES từ mật khẩu và Salt.
  const encryptionKey = await deriveEncryptionKey(
    password,
    salt
  );

  // Bước 5: Giải mã và kiểm tra authentication tag.
  // Noble AES-GCM sẽ báo lỗi nếu sai mật khẩu hoặc dữ liệu bị sửa.
  try {
    const decryptedBytes = aesGcmDecrypt(
      combinedBytes,
      encryptionKey
    );

    // Bước 6: Chuyển byte về thông điệp ban đầu.
    return utf8Decode(decryptedBytes);
  } catch {
    throw new Error(
      'Mật khẩu không đúng hoặc dữ liệu ảnh đã bị thay đổi.'
    );
  }
}

