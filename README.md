# DocFlow – Quản lý tài liệu & trình ký điện tử

Khóa luận tốt nghiệp 2026. Ứng dụng web một trang (HTML + Tailwind CSS) dùng Supabase (PostgreSQL, Auth, Storage).

## Cấu trúc
| File | Nội dung |
|---|---|
| `index.html` | Toàn bộ phần mềm |
| `config.js` | URL và khóa công khai (publishable) của Supabase |
| `supabase/01_schema.sql` | Tạo 21 bảng theo thiết kế lớp, hàm đăng nhập, Storage, dữ liệu danh mục |
| `supabase/02_rls_roles.sql` | Phân quyền Row Level Security theo vai trò |
| `supabase/03_update_v6.sql` | Lưu trang & tọa độ chữ ký trên tệp PDF |
| `supabase/04_update_v8_vi_tri_ky.sql` | Người trình ký xác định vị trí ký cho từng người ký |

## Chạy
Mở trang GitHub Pages của kho này, hoặc mở `index.html` (đặt cùng thư mục với `config.js`) bằng trình duyệt.

## Cập nhật phần mềm
Chỉ cần thay `index.html`. `config.js` giữ nguyên.
