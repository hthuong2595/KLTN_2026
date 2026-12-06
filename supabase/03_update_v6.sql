-- =====================================================================
--  DocFlow – Cập nhật v6: ký trực tiếp trên tệp gốc
--  Lưu TRANG và TỌA ĐỘ (% theo chiều rộng / chiều cao trang) của chữ ký
--  chính thức mà người ký đã chọn trên tệp PDF.
--  Chạy 1 lần: SQL Editor → New query → dán → Run. Chạy lại cũng không sao.
-- =====================================================================
alter table public.signature_placements
  add column if not exists page  smallint,   -- trang đặt chữ ký (1, 2, ...)
  add column if not exists pos_x real,       -- vị trí từ mép trái, % chiều rộng trang
  add column if not exists pos_y real;       -- vị trí từ mép trên, % chiều cao trang
