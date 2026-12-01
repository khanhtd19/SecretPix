import { decodePng } from './steganography';

// Kết quả so sánh chất lượng hai ảnh.
export type ImageQualityMetrics = {
  width: number;
  height: number;
  mse: number;
  psnr: number;
  differentPixels: number;
  differentPixelPercentage: number;
};

// So sánh ảnh gốc với ảnh sau khi giấu tin.
//
// MSE:
// - Càng thấp thì hai ảnh càng giống nhau.
// - MSE = 0 nghĩa là các kênh RGB không thay đổi.
//
// PSNR:
// - Càng cao thì chất lượng ảnh sau xử lý càng gần ảnh gốc.
// - PSNR = Infinity khi MSE = 0.
export function comparePngQuality(
  originalPng: Uint8Array,
  processedPng: Uint8Array
): ImageQualityMetrics {
  // Bước 1: Giải mã hai ảnh PNG thành dữ liệu pixel.
  const original = decodePng(originalPng);
  const processed = decodePng(processedPng);

  // Bước 2: Kiểm tra kích thước.
  if (
    original.width !== processed.width ||
    original.height !== processed.height
  ) {
    throw new Error(
      'Hai hình ảnh phải có cùng chiều rộng và chiều cao.'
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
      'Kích thước hình ảnh không hợp lệ.'
    );
  }

  // Bước 3: Tính tổng bình phương sai khác của RGB.
  // Không tính Alpha vì MSE/PSNR ở đây đánh giá ba kênh màu.
  let squaredErrorSum = 0;

  // Đếm số pixel có ít nhất một kênh RGB thay đổi.
  let differentPixels = 0;

  for (let pixelIndex = 0; pixelIndex < totalPixels; pixelIndex++) {
    let pixelHasChanged = false;

    const originalOffset =
      pixelIndex * original.channels;

    const processedOffset =
      pixelIndex * processed.channels;

    // So sánh lần lượt 3 kênh màu:
    // R = Red, G = Green, B = Blue.
    for (let channel = 0; channel < 3; channel++) {
      const originalValue =
        original.pixels[originalOffset + channel];

      const processedValue =
        processed.pixels[processedOffset + channel];

      const difference =
        originalValue - processedValue;

      squaredErrorSum += difference * difference;

      if (difference !== 0) {
        pixelHasChanged = true;
      }
    }

    if (pixelHasChanged) {
      differentPixels++;
    }
  }

  // Bước 4: Tính MSE.
  // Mỗi pixel có 3 giá trị màu RGB.
  const totalColorValues = totalPixels * 3;

  const mse =
    squaredErrorSum / totalColorValues;

  // Bước 5: Tính PSNR.
  // Giá trị màu tối đa của một kênh là 255.
  let psnr: number;

  if (mse === 0) {
    psnr = Infinity;
  } else {
    psnr =
      10 * Math.log10((255 * 255) / mse);
  }

  // Bước 6: Tính tỷ lệ pixel bị thay đổi.
  const differentPixelPercentage =
    (differentPixels / totalPixels) * 100;

  return {
    width,
    height,
    mse,
    psnr,
    differentPixels,
    differentPixelPercentage,
  };
}