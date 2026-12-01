# SecretPix

**SecretPix** là ứng dụng giấu tin trong hình ảnh, được xây dựng bằng React Native và Expo. Ứng dụng cho phép người dùng ẩn nội dung văn bản bên trong ảnh, mã hóa thông điệp và trích xuất nội dung khi cần thiết.

Dự án được thực hiện với mục đích học tập và tìm hiểu về kỹ thuật giấu tin trong ảnh (Image Steganography), mã hóa dữ liệu và phát triển ứng dụng di động.

## 1. Chức năng chính

- **Giấu tin:** Nhúng nội dung văn bản vào hình ảnh.
- **Trích xuất tin:** Đọc và khôi phục nội dung được giấu trong hình ảnh.
- **Mã hóa thông điệp:** Sử dụng AES-GCM để bảo vệ nội dung trước khi giấu tin.
- **Giải mã thông điệp:** Khôi phục nội dung gốc sau khi trích xuất.
- **So sánh chất lượng ảnh:** Hỗ trợ đánh giá sự thay đổi giữa ảnh gốc và ảnh sau khi giấu tin thông qua các chỉ số như MSE và PSNR.

## 2. Công nghệ sử dụng

| Công nghệ | Vai trò |
|---|---|
| React Native | Xây dựng giao diện ứng dụng di động |
| Expo SDK 58 | Môi trường phát triển ứng dụng |
| TypeScript | Ngôn ngữ lập trình |
| Expo Router | Điều hướng giữa các màn hình |
| AES-GCM | Mã hóa và xác thực dữ liệu |
| @noble/ciphers | Hỗ trợ thuật toán mã hóa |
| fflate | Hỗ trợ nén và giải nén dữ liệu |
| react-native-get-random-values | Hỗ trợ tạo số ngẫu nhiên an toàn |

## 3. Cấu trúc dự án

```text
SecretPix/
├── backend/
│   └── .gitkeep
│
├── mobile/
│   ├── assets/
│   ├── src/
│   │   ├── app/
│   │   │   ├── index.tsx
│   │   │   ├── hide.tsx
│   │   │   ├── extract.tsx
│   │   │   ├── compare.tsx
│   │   │   └── explore.tsx
│   │   │
│   │   ├── components/
│   │   ├── constants/
│   │   ├── hooks/
│   │   └── utils/
│   │       ├── aesGcm.ts
│   │       ├── imageQuality.ts
│   │       ├── messageEncryption.ts
│   │       ├── secureRandom.ts
│   │       ├── steganography.ts
│   │       └── twoFactorEncryption.ts
│   │
│   ├── app.json
│   ├── eas.json
│   ├── package.json
│   └── tsconfig.json
│
└── README.md
```

## 4. Cài đặt và chạy dự án

### Yêu cầu

- Node.js
- npm
- Git
- Android Studio hoặc thiết bị Android
- Expo CLI thông qua npx

### Bước 1: Tải mã nguồn

```bash
git clone https://github.com/khanhtd19/SecretPix.git
```

### Bước 2: Di chuyển vào thư mục mobile

```bash
cd SecretPix/mobile
```

### Bước 3: Cài đặt thư viện

```bash
npm install
```

### Bước 4: Khởi chạy ứng dụng

```bash
npx expo start --dev-client
```

**Lưu ý:** SecretPix sử dụng module tạo số ngẫu nhiên native. Vì vậy, cần sử dụng Development Build tương thích thay vì chạy trực tiếp bằng Expo Go thông thường.

## 5. Nguyên lý hoạt động

Quy trình giấu tin cơ bản:

1. Người dùng chọn hình ảnh và nhập nội dung cần giấu.
2. Nội dung được mã hóa trước khi nhúng vào ảnh.
3. Dữ liệu đã mã hóa được nhúng vào hình ảnh bằng kỹ thuật giấu tin.
4. Ứng dụng tạo ra hình ảnh chứa thông điệp.

Quy trình trích xuất:

1. Người dùng chọn hình ảnh có chứa dữ liệu.
2. Ứng dụng đọc và trích xuất dữ liệu được nhúng.
3. Dữ liệu được giải mã.
4. Hiển thị nội dung thông điệp ban đầu.

## 6. Tác giả và mục đích

**SecretPix** là dự án học tập thuộc lĩnh vực Công nghệ thông tin.

- GitHub: [khanhtd19](https://github.com/khanhtd19)
- Repository: [SecretPix](https://github.com/khanhtd19/SecretPix)

Dự án được phát triển nhằm tìm hiểu và áp dụng kiến thức về lập trình ứng dụng di động, xử lý hình ảnh, giấu tin và bảo mật dữ liệu.

---

