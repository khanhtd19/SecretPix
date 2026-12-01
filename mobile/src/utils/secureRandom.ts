import { Platform, TurboModuleRegistry, type TurboModule } from 'react-native';

/**
 * Native module của react-native-get-random-values.
 * Module sinh dữ liệu bằng bộ tạo số ngẫu nhiên bảo mật của hệ điều hành.
 */
interface RNGetRandomValuesSpec extends TurboModule {
  getRandomBase64(byteLength: number): string;
}

let randomModule: RNGetRandomValuesSpec | null | undefined;

const BASE64_ALPHABET =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

function getRandomModule(): RNGetRandomValuesSpec {
  if (randomModule === undefined) {
    randomModule = TurboModuleRegistry.get<RNGetRandomValuesSpec>(
      'RNGetRandomValues'
    );
  }

  if (!randomModule) {
    throw new Error(
      'Không tìm thấy RNGetRandomValues. Hãy cài lại package và tạo Development Build mới; module này không có sẵn trong Expo Go mặc định.'
    );
  }

  return randomModule;
}

function decodeBase64(value: string): Uint8Array {
  const clean = value.replace(/\s/g, '');

  if (
    clean.length === 0 ||
    clean.length % 4 !== 0 ||
    !/^[A-Za-z0-9+/]*={0,2}$/.test(clean)
  ) {
    throw new Error('Nguồn ngẫu nhiên trả về dữ liệu không hợp lệ.');
  }

  const padding = clean.endsWith('==')
    ? 2
    : clean.endsWith('=')
      ? 1
      : 0;

  const result = new Uint8Array((clean.length / 4) * 3 - padding);
  let resultIndex = 0;

  for (let index = 0; index < clean.length; index += 4) {
    const a = BASE64_ALPHABET.indexOf(clean[index]);
    const b = BASE64_ALPHABET.indexOf(clean[index + 1]);
    const c = clean[index + 2] === '='
      ? 0
      : BASE64_ALPHABET.indexOf(clean[index + 2]);
    const d = clean[index + 3] === '='
      ? 0
      : BASE64_ALPHABET.indexOf(clean[index + 3]);

    if (a < 0 || b < 0 || c < 0 || d < 0) {
      throw new Error('Dữ liệu Base64 từ nguồn ngẫu nhiên bị lỗi.');
    }

    const block = (a << 18) | (b << 12) | (c << 6) | d;

    if (resultIndex < result.length) {
      result[resultIndex++] = (block >> 16) & 0xff;
    }
    if (resultIndex < result.length) {
      result[resultIndex++] = (block >> 8) & 0xff;
    }
    if (resultIndex < result.length) {
      result[resultIndex++] = block & 0xff;
    }
  }

  return result;
}

/**
 * Tạo byte ngẫu nhiên bằng native CSPRNG của Android/iOS.
 * Không dùng Math.random() làm nguồn dự phòng vì không an toàn cho khóa mật mã.
 */
export function secureRandomBytes(byteLength: number): Uint8Array {
  if (
    !Number.isSafeInteger(byteLength) ||
    byteLength <= 0 ||
    byteLength > 65536
  ) {
    throw new Error('Độ dài dữ liệu ngẫu nhiên phải từ 1 đến 65536 byte.');
  }

  // Trên web dùng Web Crypto có sẵn của trình duyệt.
  if (Platform.OS === 'web') {
    const webCrypto = (globalThis as any).crypto;

    if (!webCrypto || typeof webCrypto.getRandomValues !== 'function') {
      throw new Error('Trình duyệt không hỗ trợ crypto.getRandomValues.');
    }

    const result = new Uint8Array(byteLength);
    const chunkSize = 65536;

    for (let offset = 0; offset < result.length; offset += chunkSize) {
      webCrypto.getRandomValues(
        result.subarray(offset, Math.min(offset + chunkSize, result.length))
      );
    }

    return result;
  }

  // Trên Android/iOS dùng native CSPRNG, không phụ thuộc ExpoCrypto.
  const base64 = getRandomModule().getRandomBase64(byteLength);
  const bytes = decodeBase64(base64);

  if (bytes.length !== byteLength) {
    throw new Error('Nguồn ngẫu nhiên trả về số byte không đúng yêu cầu.');
  }

  return bytes;
}
