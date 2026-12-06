-- =====================================================================
--  DocFlow – Cập nhật v8: NGƯỜI TRÌNH KÝ XÁC ĐỊNH VỊ TRÍ KÝ
--  Lưu vị trí ký mà người trình chỉ định cho từng bước ký trên tệp PDF
--  (tọa độ % theo chiều rộng / chiều cao trang).
--   • Ký chính thức: page + pos_x + pos_y
--   • Ký nháy: pos_x + pos_y (page để trống) – áp dụng cho mọi trang được ký nháy
--  Để trống tất cả → dùng vị trí mặc định. Chạy lại nhiều lần không sao.
-- =====================================================================
alter table public.signing_steps
  add column if not exists page  smallint,   -- trang đặt ô ký chính thức
  add column if not exists pos_x real,       -- % từ mép trái trang
  add column if not exists pos_y real;       -- % từ mép trên trang
