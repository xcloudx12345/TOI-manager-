# Quản lý quyền sử dụng TOI v29

APK cho sử dụng tự động sau lần kiểm tra mạng đầu tiên. Bạn chỉ cần quản lý
những ID muốn chặn; không phải duyệt từng máy mới.

## Chặn hoặc mở lại một máy

1. Đăng nhập tài khoản chủ repo `xcloudx12345`.
2. Mở https://github.com/xcloudx12345/TOI-manager-/actions/workflows/manage-device.yml.
3. Chọn **Run workflow**, nhánh **main**.
4. Chọn **blacklist** để chặn hoặc **unblock** để mở lại.
5. Dán ID thiết bị gồm 64 ký tự, thêm lý do nếu cần rồi chạy.
6. Đợi lượt chạy báo thành công. File `licenses.signed.json` sẽ được cập nhật.

Ứng dụng đang chạy kiểm tra lại khoảng 5 phút một lần khi có mạng. Độ trễ mạng
và bộ nhớ đệm GitHub có thể làm lệnh chặn đến chậm hơn. Khi bị chặn, ứng dụng
hiển thị thông báo rồi kết thúc phiên chơi.

Trong lần kiểm tra thực tế, bản mở khóa xuất hiện qua link công khai sau khoảng
5 phút do cache. Thời gian nhận lệnh còn phụ thuộc vào chu kỳ kiểm tra của app.

Máy mất mạng vẫn được dùng tối đa **24 giờ kể từ lần tải chính sách hợp lệ gần
nhất**. Khởi động lại ứng dụng hoặc máy không bắt đầu lại 24 giờ. Khi hết thời
gian đó, máy cần có mạng để kiểm tra lại. Chính sách ký có hiệu lực 48 giờ và
workflow gia hạn chạy mỗi giờ; cần giữ workflow này hoạt động.

## Lấy ID thiết bị

Sau lần mở game đầu tiên, tìm trong dữ liệu của game:

```text
Android/data/com.guigugame.guigubahuangoverseas/files/TOI/license/device-id.txt
Android/data/com.guigugame.guigubahuangoverseas/files/TOI/license/device-request.json
Android/data/com.guigugame.guigubahuangoverseas/files/TOI/license/device-license.log
```

ID là mã băm có ràng buộc với ứng dụng, khóa ký và Android ID. Android ID gốc
không được ghi vào các tệp này. Trên thiết bị thông thường, cài lại APK bằng
cùng khóa ký, trên cùng người dùng Android vẫn cho cùng ID. Đổi người dùng
Android hoặc khôi phục cài đặt gốc có thể đổi ID. Thiết bị không cung cấp Android
ID hợp lệ dùng ID dự phòng từ Android Keystore; ID dự phòng có thể đổi khi gỡ app.

GitHub chỉ phục vụ blacklist và **không tự nhận danh sách mọi thiết bị**. ID được
lưu cục bộ để gửi cho chủ ứng dụng khi cần. Repo công khai chỉ chứa các ID đã
chặn và lý do chặn; tránh ghi thông tin riêng tư vào lý do.

## Những gì v29 bảo vệ

- Xác minh cùng chứng thư ký APK với v28.
- Xác minh bảng băm có chữ ký cho manifest, tất cả DEX và thư viện native,
  metadata và runtime trước khi chạy game.
- Mã hóa runtime trong APK bằng AES-256-GCM và kiểm tra tính toàn vẹn khi giải mã.
- Làm rối mã Java của lớp bảo vệ; kiểm tra quyền trước các đường nạp runtime.
- Tắt chế độ debug, sao lưu app và truy cập trực tiếp từ bên ngoài vào activity game.
- Xác minh chữ ký blacklist, phiên bản chính sách, thời hạn và dấu hiệu lùi đồng hồ.

Mã chạy ở phía thiết bị có thể bị sửa hoặc vượt qua trên máy đã can thiệp/root.
Khóa giải mã phía client có thể bị trích xuất, và runtime phải được giải mã vào
vùng dữ liệu riêng của app để chạy. Đây là các lớp tăng chi phí sao chép/chỉnh sửa,
không phải bảo vệ tuyệt đối.

## Khóa quản trị và sự cố

Chỉ khóa ký chính sách nằm trong Actions secret `LICENSE_SIGNING_KEY_PEM`.
Không đưa keystore APK, mật khẩu ký, khóa ECDSA riêng hoặc `runtime-key.bin`
vào repo công khai. Bản gốc riêng đang được giữ trong workspace của chủ ứng dụng.

Nếu app không tải được chính sách, kiểm tra workflow **Renew signed device policy**
và mạng/ngày giờ của máy. Không tự chạy `init` để tạo khóa quản trị mới cho APK đã
phát hành; APK chỉ tin khóa công khai đã đóng trong bản build.

V29 được build trên v28, giữ nguyên runtime sau giải mã, metadata, bản Việt hóa
và engine. TTS FIX2 vẫn là mod ZIP riêng; thay APK không tự thay bản mod TTS đã nhập.
