
import { zlibSync, unzlibSync } from 'fflate';

// =====================================================
// CẤU HÌNH
// =====================================================

const PNG_SIGNATURE = new Uint8Array([
  137, 80, 78, 71, 13, 10, 26, 10,
]);

const MAGIC = new Uint8Array([83, 80, 88, 49]); // SPX1

const HEADER_LENGTH = 8;

type PngImage = {
  width: number;
  height: number;
  channels: number;
  pixels: Uint8Array;
};

// =====================================================
// XỬ LÝ UTF-8
// =====================================================

function utf8Encode(value: string): Uint8Array {
  const encoded = encodeURIComponent(value);
  const bytes: number[] = [];

  for (let i = 0; i < encoded.length;) {
    if (encoded[i] === '%') {
      bytes.push(parseInt(encoded.slice(i + 1, i + 3), 16));
      i += 3;
    } else {
      bytes.push(encoded.charCodeAt(i));
      i++;
    }
  }

  return new Uint8Array(bytes);
}

function utf8Decode(bytes: Uint8Array): string {
  let encoded = '';

  for (const byte of bytes) {
    encoded += `%${byte.toString(16).padStart(2, '0')}`;
  }

  try {
    return decodeURIComponent(encoded);
  } catch {
    throw new Error(
      'Thông điệp chứa dữ liệu UTF-8 không hợp lệ.'
    );
  }
}

export function getUtf8ByteLength(value: string): number {
  return utf8Encode(value).length;
}

// =====================================================
// CRC32
// =====================================================

function crc32(data: Uint8Array): number {
  let crc = 0xffffffff;

  for (const byte of data) {
    crc ^= byte;

    for (let i = 0; i < 8; i++) {
      crc =
        (crc >>> 1) ^
        (crc & 1 ? 0xedb88320 : 0);
    }
  }

  return (crc ^ 0xffffffff) >>> 0;
}

// =====================================================
// XỬ LÝ SỐ NGUYÊN VÀ BYTE
// =====================================================

function readUint32(
  data: Uint8Array,
  offset: number
): number {
  if (offset < 0 || offset + 4 > data.length) {
    throw new Error(
      'Dữ liệu PNG bị thiếu hoặc không hợp lệ.'
    );
  }

  return (
    data[offset] * 0x1000000 +
    data[offset + 1] * 0x10000 +
    data[offset + 2] * 0x100 +
    data[offset + 3]
  );
}

function writeUint32(value: number): Uint8Array {
  return new Uint8Array([
    (value >>> 24) & 255,
    (value >>> 16) & 255,
    (value >>> 8) & 255,
    value & 255,
  ]);
}

function asciiBytes(value: string): Uint8Array {
  return new Uint8Array(
    Array.from(value, (char) => char.charCodeAt(0))
  );
}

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
// TẠO PNG CHUNK
// =====================================================

function createChunk(
  type: string,
  data: Uint8Array
): Uint8Array {
  const typeBytes = asciiBytes(type);

  const crcInput = concatBytes(typeBytes, data);

  const result = new Uint8Array(12 + data.length);

  result.set(writeUint32(data.length), 0);
  result.set(typeBytes, 4);
  result.set(data, 8);

  result.set(
    writeUint32(crc32(crcInput)),
    8 + data.length
  );

  return result;
}

// =====================================================
// KIỂM TRA PNG SIGNATURE
// =====================================================

function validatePngSignature(data: Uint8Array): void {
  if (data.length < PNG_SIGNATURE.length) {
    throw new Error(
      'Dữ liệu ảnh quá ngắn hoặc không hợp lệ.'
    );
  }

  for (let i = 0; i < PNG_SIGNATURE.length; i++) {
    if (data[i] !== PNG_SIGNATURE[i]) {
      throw new Error(
        'File không phải ảnh PNG hợp lệ.'
      );
    }
  }
}

// =====================================================
// GIẢI MÃ PNG THÀNH PIXEL
// =====================================================

export function decodePng(data: Uint8Array): PngImage {
  validatePngSignature(data);

  let width = 0;
  let height = 0;
  let channels = 0;

  const idatParts: Uint8Array[] = [];

  let offset = 8;

  let foundIHDR = false;
  let foundIDAT = false;
  let foundIEND = false;

  while (offset + 12 <= data.length) {
    const length = readUint32(data, offset);

    if (length > data.length - offset - 12) {
      throw new Error(
        'Cấu trúc PNG bị lỗi hoặc dữ liệu bị thiếu.'
      );
    }

    const typeBytes = data.slice(
      offset + 4,
      offset + 8
    );

    const type = String.fromCharCode(
      ...typeBytes
    );

    const chunkData = data.slice(
      offset + 8,
      offset + 8 + length
    );

    const storedCRC = readUint32(
      data,
      offset + 8 + length
    );

    // Kiểm tra CRC32 của từng chunk.
    const calculatedCRC = crc32(
      concatBytes(typeBytes, chunkData)
    );

    if (storedCRC !== calculatedCRC) {
      throw new Error(
        `PNG bị lỗi toàn vẹn tại chunk ${type}. Dữ liệu ảnh có thể đã bị thay đổi hoặc hỏng.`
      );
    }

    if (!foundIHDR && type !== 'IHDR') {
      throw new Error(
        'PNG không có chunk IHDR ở vị trí hợp lệ.'
      );
    }

    if (type === 'IHDR') {
      if (foundIHDR || offset !== 8 || length !== 13) {
        throw new Error(
          'Thông tin PNG không hợp lệ.'
        );
      }

      foundIHDR = true;

      width = readUint32(chunkData, 0);
      height = readUint32(chunkData, 4);

      const bitDepth = chunkData[8];
      const colorType = chunkData[9];
      const compression = chunkData[10];
      const filter = chunkData[11];
      const interlace = chunkData[12];

      if (!width || !height) {
        throw new Error(
          'Kích thước ảnh PNG không hợp lệ.'
        );
      }

      if (bitDepth !== 8) {
        throw new Error(
          'Chỉ hỗ trợ PNG 8-bit.'
        );
      }

      if (colorType !== 2 && colorType !== 6) {
        throw new Error(
          'Ảnh phải ở định dạng RGB hoặc RGBA.'
        );
      }

      if (
        compression !== 0 ||
        filter !== 0 ||
        interlace !== 0
      ) {
        throw new Error(
          'Định dạng PNG này chưa được hỗ trợ.'
        );
      }

      channels = colorType === 2 ? 3 : 4;
    } else if (type === 'IDAT') {
      if (foundIEND) {
        throw new Error(
          'Cấu trúc PNG không hợp lệ.'
        );
      }

      foundIDAT = true;
      idatParts.push(chunkData);
    } else if (type === 'IEND') {
      if (length !== 0 || !foundIDAT) {
        throw new Error(
          'Chunk IEND không hợp lệ.'
        );
      }

      foundIEND = true;

      offset += 12 + length;

      if (offset !== data.length) {
        throw new Error(
          'PNG có dữ liệu thừa hoặc cấu trúc không hợp lệ.'
        );
      }

      break;
    } else if (foundIDAT && !foundIEND) {
      // Các chunk phụ được bỏ qua.
      // Không sử dụng chúng trong quá trình giải mã pixel.
    }

    offset += 12 + length;
  }

  if (
    !foundIHDR ||
    !foundIDAT ||
    !foundIEND ||
    !width ||
    !height ||
    !channels
  ) {
    throw new Error(
      'Không đọc được đầy đủ cấu trúc ảnh PNG.'
    );
  }

  // Kiểm tra kích thước trước khi cấp phát bộ nhớ.
  const stride = width * channels;

  if (
    !Number.isSafeInteger(stride) ||
    stride <= 0
  ) {
    throw new Error(
      'Kích thước dữ liệu ảnh không hợp lệ.'
    );
  }

  const expectedLength = height * (stride + 1);

  if (
    !Number.isSafeInteger(expectedLength) ||
    expectedLength <= 0
  ) {
    throw new Error(
      'Kích thước dữ liệu ảnh PNG không hợp lệ.'
    );
  }

  // Ghép các IDAT chunk.
  const totalLength = idatParts.reduce(
    (sum, part) => sum + part.length,
    0
  );

  const compressed = new Uint8Array(totalLength);

  let position = 0;

  for (const part of idatParts) {
    compressed.set(part, position);
    position += part.length;
  }

  // Giải nén dữ liệu pixel.
  let raw: Uint8Array;

  try {
    raw = unzlibSync(compressed);
  } catch {
    throw new Error(
      'Không thể giải nén dữ liệu ảnh PNG.'
    );
  }

  if (raw.length !== expectedLength) {
    throw new Error(
      'Kích thước dữ liệu ảnh PNG không hợp lệ.'
    );
  }

  const pixels = new Uint8Array(height * stride);

  let rawOffset = 0;

  // Khôi phục từng dòng pixel.
  for (let y = 0; y < height; y++) {
    const filterType = raw[rawOffset++];

    if (filterType > 4) {
      throw new Error(
        'Bộ lọc PNG không được hỗ trợ.'
      );
    }

    for (let x = 0; x < stride; x++) {
      const value = raw[rawOffset++];

      const left =
        x >= channels
          ? pixels[y * stride + x - channels]
          : 0;

      const above =
        y > 0
          ? pixels[(y - 1) * stride + x]
          : 0;

      const upperLeft =
        y > 0 && x >= channels
          ? pixels[
              (y - 1) * stride + x - channels
            ]
          : 0;

      let result = value;

      if (filterType === 1) {
        result = value + left;
      } else if (filterType === 2) {
        result = value + above;
      } else if (filterType === 3) {
        result =
          value + Math.floor((left + above) / 2);
      } else if (filterType === 4) {
        const p = left + above - upperLeft;

        const pa = Math.abs(p - left);
        const pb = Math.abs(p - above);
        const pc = Math.abs(p - upperLeft);

        const predictor =
          pa <= pb && pa <= pc
            ? left
            : pb <= pc
              ? above
              : upperLeft;

        result = value + predictor;
      }

      pixels[y * stride + x] = result & 255;
    }
  }

  return {
    width,
    height,
    channels,
    pixels,
  };
}

// =====================================================
// MÃ HÓA PIXEL THÀNH PNG
// =====================================================

function encodePng(image: PngImage): Uint8Array {
  const {
    width,
    height,
    channels,
    pixels,
  } = image;

  const stride = width * channels;

  if (
    pixels.length !== height * stride ||
    (channels !== 3 && channels !== 4)
  ) {
    throw new Error(
      'Dữ liệu pixel không hợp lệ.'
    );
  }

  // Dùng bộ lọc 0 cho từng dòng.
  const raw = new Uint8Array(
    height * (stride + 1)
  );

  let offset = 0;

  for (let y = 0; y < height; y++) {
    raw[offset++] = 0;

    raw.set(
      pixels.subarray(
        y * stride,
        (y + 1) * stride
      ),
      offset
    );

    offset += stride;
  }

  const ihdr = new Uint8Array(13);

  ihdr.set(writeUint32(width), 0);
  ihdr.set(writeUint32(height), 4);

  ihdr[8] = 8;
  ihdr[9] = channels === 3 ? 2 : 6;
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const chunks = [
    createChunk('IHDR', ihdr),
    createChunk('IDAT', zlibSync(raw)),
    createChunk('IEND', new Uint8Array(0)),
  ];

  const totalLength =
    8 +
    chunks.reduce(
      (sum, chunk) => sum + chunk.length,
      0
    );

  const result = new Uint8Array(totalLength);

  result.set(PNG_SIGNATURE);

  offset = 8;

  for (const chunk of chunks) {
    result.set(chunk, offset);
    offset += chunk.length;
  }

  return result;
}

// =====================================================
// VỊ TRÍ KÊNH MÀU RGB
// =====================================================

// Bỏ qua kênh Alpha nếu ảnh là RGBA.
function getColorChannelIndex(
  pixelIndex: number,
  channels: number
): number {
  return (
    Math.floor(pixelIndex / 3) * channels +
    (pixelIndex % 3)
  );
}

// =====================================================
// TẠO PAYLOAD
// =====================================================

function createPayload(
  data: Uint8Array
): Uint8Array {
  if (data.length === 0) {
    throw new Error(
      'Không có dữ liệu cần giấu.'
    );
  }

  const payload = new Uint8Array(
    MAGIC.length + 4 + data.length
  );

  payload.set(MAGIC, 0);
  payload.set(writeUint32(data.length), 4);
  payload.set(data, HEADER_LENGTH);

  return payload;
}

// =====================================================
// TÍNH DUNG LƯỢNG ẢNH
// =====================================================

function calculateRawCapacity(
  image: PngImage
): number {
  const totalColorChannels =
    image.width * image.height * 3;

  return Math.floor(totalColorChannels / 8);
}

export function getMessageCapacity(
  pngData: Uint8Array
): number {
  const image = decodePng(pngData);

  return Math.max(
    0,
    calculateRawCapacity(image) - HEADER_LENGTH
  );
}

// =====================================================
// GIẤU DỮ LIỆU NHỊ PHÂN
// =====================================================

export function hideDataLSB(
  pngData: Uint8Array,
  data: Uint8Array
): Uint8Array {
  if (!data || data.length === 0) {
    throw new Error(
      'Không có dữ liệu cần giấu.'
    );
  }

  const image = decodePng(pngData);
  const payload = createPayload(data);

  const capacity = calculateRawCapacity(image);

  if (payload.length > capacity) {
    throw new Error(
      `Ảnh không đủ dung lượng. Dữ liệu cần ${data.length} byte, ảnh chỉ chứa tối đa ${Math.max(
        0,
        capacity - HEADER_LENGTH
      )} byte.`
    );
  }

  let bitIndex = 0;

  for (let i = 0; i < payload.length; i++) {
    for (let bit = 7; bit >= 0; bit--) {
      const value = (payload[i] >>> bit) & 1;

      const channelIndex = getColorChannelIndex(
        bitIndex,
        image.channels
      );

      image.pixels[channelIndex] =
        (image.pixels[channelIndex] & 0xfe) |
        value;

      bitIndex++;
    }
  }

  return encodePng(image);
}

// =====================================================
// TRÍCH XUẤT DỮ LIỆU NHỊ PHÂN
// =====================================================

export function extractDataLSB(
  pngData: Uint8Array
): Uint8Array {
  const image = decodePng(pngData);

  const capacity = calculateRawCapacity(image);

  if (capacity < HEADER_LENGTH) {
    throw new Error(
      'Ảnh không đủ dữ liệu để đọc thông điệp.'
    );
  }

  function readByte(byteIndex: number): number {
    let value = 0;

    for (let bit = 0; bit < 8; bit++) {
      const channelIndex = getColorChannelIndex(
        byteIndex * 8 + bit,
        image.channels
      );

      value =
        (value << 1) |
        (image.pixels[channelIndex] & 1);
    }

    return value;
  }

  // Kiểm tra chữ ký SPX1.
  for (let i = 0; i < MAGIC.length; i++) {
    if (readByte(i) !== MAGIC[i]) {
      throw new Error(
        'Không tìm thấy dữ liệu SecretPix trong ảnh. Ảnh có thể không chứa thông điệp hoặc đã bị xử lý lại.'
      );
    }
  }

  // Đọc độ dài dữ liệu.
  const length =
    readByte(4) * 0x1000000 +
    readByte(5) * 0x10000 +
    readByte(6) * 0x100 +
    readByte(7);

  if (
    !Number.isSafeInteger(length) ||
    length <= 0 ||
    length > capacity - HEADER_LENGTH
  ) {
    throw new Error(
      'Độ dài dữ liệu không hợp lệ. Ảnh có thể đã bị thay đổi hoặc nén.'
    );
  }

  const data = new Uint8Array(length);

  for (let i = 0; i < length; i++) {
    data[i] = readByte(i + HEADER_LENGTH);
  }

  return data;
}

// =====================================================
// GIẤU THÔNG ĐIỆP VĂN BẢN
// =====================================================

// Giữ lại API cũ để không làm hỏng hide.tsx hiện tại.
export function hideMessageLSB(
  pngData: Uint8Array,
  message: string
): Uint8Array {
  if (!message.trim()) {
    throw new Error(
      'Vui lòng nhập thông điệp.'
    );
  }

  const messageBytes = utf8Encode(message);

  return hideDataLSB(pngData, messageBytes);
}

// =====================================================
// TRÍCH XUẤT THÔNG ĐIỆP VĂN BẢN
// =====================================================

// Giữ lại API cũ để không làm hỏng extract.tsx hiện tại.
export function extractMessageLSB(
  pngData: Uint8Array
): string {
  const messageBytes = extractDataLSB(pngData);

  return utf8Decode(messageBytes);
}
