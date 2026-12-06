-- =====================================================================
--  DocFlow – PHÂN QUYỀN THEO VAI TRÒ BẰNG ROW LEVEL SECURITY (RLS)
--
--  THỨ TỰ: supabase_schema.sql → bấm "Khởi tạo tài khoản & dữ liệu mẫu" trên
--  ứng dụng → RỒI MỚI chạy file này (SQL Editor → New query → dán → Run).
--  (Dữ liệu mẫu gồm tài liệu của nhiều người; sau khi bật file này, Quản trị viên
--   không được tạo tài liệu đứng tên người khác nên bước nạp mẫu sẽ bị chặn.)
--  Dùng bản DocFlow_v5_supabase.html MỚI NHẤT đi kèm file này.
--  Có thể chạy lại nhiều lần. File này:
--   1. Bỏ chính sách cũ "active users full access" (ai đăng nhập cũng đọc/ghi hết)
--   2. Tạo các hàm kiểm tra quyền dựa trên bảng role_permissions
--      → Quản trị viên đổi quyền của vai trò trên giao diện là CSDL áp dụng ngay
--   3. Tạo chính sách riêng cho từng bảng và từng thao tác (SELECT/INSERT/UPDATE/DELETE)
--   4. Chặn thông báo/email trùng, cung cấp mã tài liệu tiếp theo, bổ sung
--      ảnh chữ ký vào các vị trí ký cũ
--
--  Nguyên tắc (bám ma trận phân quyền mục 3.1.3):
--   • Mọi kiểm tra đều theo MÃ QUYỀN của vai trò (doc.upload, sign.sign...),
--     không gắn cứng tên vai trò.
--   • Tài khoản bị khóa (LOCKED) không có quyền nào.
--   • Xem tài liệu: có quyền doc.view_all; hoặc là chủ sở hữu; hoặc được cấp
--     quyền xem; hoặc là người ký đã đến lượt; hoặc có doc.view_dept và tài liệu
--     công khai trong phòng ban mình / gửi tới phòng ban mình.
-- =====================================================================

-- ---------------------------------------------------------------------
-- 1. HÀM KIỂM TRA QUYỀN
--    security definer: chạy với quyền chủ sở hữu để tự đọc bảng mà không bị
--    chính RLS chặn (tránh vòng lặp chính sách).
-- ---------------------------------------------------------------------

-- Mã người dùng (users.id) đang đăng nhập, NULL nếu bị khóa / chưa gắn
create or replace function public.app_uid()
returns integer language sql stable security definer set search_path = public as $$
  select id from public.users where auth_id = auth.uid() and status = 'ACTIVE';
$$;

-- Người đang đăng nhập có mã quyền p hay không
create or replace function public.has_perm(p text)
returns boolean language sql stable security definer set search_path = public as $$
  select exists (
    select 1 from public.users u
    join public.role_permissions rp on rp.role_id = u.role_id
    where u.auth_id = auth.uid() and u.status = 'ACTIVE' and rp.permission_code = p);
$$;

create or replace function public.doc_exists(d text)
returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.documents where id = d);
$$;

-- Là chủ sở hữu tài liệu
create or replace function public.is_doc_owner(d text)
returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.documents where id = d and owner_id = public.app_uid());
$$;

-- Tham gia ký tài liệu (only_reached = true: chỉ tính bước đã đến lượt)
create or replace function public.is_doc_signer(d text, only_reached boolean default true)
returns boolean language sql stable security definer set search_path = public as $$
  select exists (
    select 1 from public.signing_steps s
    join public.signing_requests r on r.id = s.request_id
    where r.doc_id = d and s.user_id = public.app_uid()
      and (not only_reached or s.status <> 'WAITING'));
$$;

-- Quy tắc XEM tài liệu (giống hàm canView trên giao diện)
create or replace function public.can_view_doc(d text)
returns boolean language sql stable security definer set search_path = public as $$
  select public.app_uid() is not null and (
       public.has_perm('doc.view_all')
    or public.is_doc_owner(d)
    or exists (select 1 from public.document_access a where a.doc_id = d and a.user_id = public.app_uid())
    or public.is_doc_signer(d, true)
    or (public.has_perm('doc.view_dept') and exists (
          select 1 from public.documents x
          join public.users me on me.id = public.app_uid()
          where x.id = d and (
               (x.is_public and x.dept_id = me.dept_id)
            or exists (select 1 from public.document_recipients rc where rc.doc_id = x.id and rc.dept_id = me.dept_id)))));
$$;

-- Quản lý tài liệu (phân quyền xem, lưu trữ...): chủ sở hữu hoặc quyền xem & quản lý toàn bộ
create or replace function public.can_manage_doc(d text)
returns boolean language sql stable security definer set search_path = public as $$
  select public.has_perm('doc.view_all') or public.is_doc_owner(d);
$$;

-- Xóa tài liệu: (chủ sở hữu có doc.delete) hoặc doc.view_all, và tài liệu CHƯA từng trình ký
create or replace function public.can_delete_doc(d text)
returns boolean language sql stable security definer set search_path = public as $$
  select ((public.is_doc_owner(d) and public.has_perm('doc.delete')) or public.has_perm('doc.view_all'))
     and not exists (select 1 from public.signing_requests where doc_id = d);
$$;

-- Sửa / xóa mẫu trình ký: người tạo có tpl.manage, hoặc quản trị người dùng
create or replace function public.can_edit_tpl(t text)
returns boolean language sql stable security definer set search_path = public as $$
  select public.has_perm('user.manage') or (public.has_perm('tpl.manage') and exists (
    select 1 from public.signing_templates where id = t and creator_id = public.app_uid()));
$$;

create or replace function public.req_doc(r text)
returns text language sql stable security definer set search_path = public as $$
  select doc_id from public.signing_requests where id = r;
$$;

-- Người trình ký của yêu cầu
create or replace function public.is_req_submitter(r text)
returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.signing_requests where id = r and submitter_id = public.app_uid());
$$;

-- Người ký trong yêu cầu, có quyền sign.sign
create or replace function public.is_req_signer(r text)
returns boolean language sql stable security definer set search_path = public as $$
  select public.has_perm('sign.sign') and exists (
    select 1 from public.signing_steps where request_id = r and user_id = public.app_uid() and status <> 'WAITING');
$$;

-- Mã lớn nhất hiện có (kể cả tài liệu người dùng không được xem) để sinh mã mới không trùng
create or replace function public.next_ids()
returns json language sql stable security definer set search_path = public as $$
  select json_build_object(
    'doc',  (select coalesce(max((substring(id from '(\d+)$'))::int), 0) from public.documents),
    'req',  (select coalesce(max((substring(id from '(\d+)$'))::int), 0) from public.signing_requests),
    'tpl',  (select coalesce(max((substring(id from '(\d+)$'))::int), 0) from public.signing_templates),
    'role', (select coalesce(max((substring(id from '^R(\d+)$'))::int), 0) from public.roles),
    'user', (select coalesce(max(id), 0) from public.users));
$$;

revoke execute on function public.app_uid(), public.has_perm(text), public.doc_exists(text),
  public.is_doc_owner(text), public.is_doc_signer(text, boolean), public.can_view_doc(text),
  public.can_manage_doc(text), public.can_delete_doc(text), public.can_edit_tpl(text),
  public.req_doc(text), public.is_req_submitter(text), public.is_req_signer(text), public.next_ids() from public;
grant execute on function public.app_uid(), public.has_perm(text), public.doc_exists(text),
  public.is_doc_owner(text), public.is_doc_signer(text, boolean), public.can_view_doc(text),
  public.can_manage_doc(text), public.can_delete_doc(text), public.can_edit_tpl(text),
  public.req_doc(text), public.is_req_submitter(text), public.is_req_signer(text), public.next_ids() to authenticated;

-- ---------------------------------------------------------------------
-- 2. BỎ CHÍNH SÁCH CŨ
-- ---------------------------------------------------------------------
do $$
declare r record;
begin
  for r in select tablename, policyname from pg_policies
           where schemaname = 'public' and tablename in ('roles','role_permissions','users','login_history',
             'documents','document_recipients','document_access','signing_templates','template_stages',
             'template_steps','signing_requests','signing_stages','signing_steps','signature_placements',
             'signing_history','signatures','notifications','email_reminders')
  loop
    execute format('drop policy %I on public.%I', r.policyname, r.tablename);
  end loop;
end $$;

-- ---------------------------------------------------------------------
-- 3. CHÍNH SÁCH TỪNG BẢNG
-- ---------------------------------------------------------------------

-- 3.1 Vai trò & quyền: ai đăng nhập cũng xem được (để hiển thị), chỉ role.manage được sửa
create policy roles_select on public.roles for select to authenticated using (public.app_uid() is not null);
create policy roles_insert on public.roles for insert to authenticated with check (public.has_perm('role.manage'));
create policy roles_update on public.roles for update to authenticated using (public.has_perm('role.manage')) with check (public.has_perm('role.manage'));
create policy roles_delete on public.roles for delete to authenticated using (public.has_perm('role.manage') and not is_system);

create policy rp_select on public.role_permissions for select to authenticated using (public.app_uid() is not null);
create policy rp_insert on public.role_permissions for insert to authenticated with check (public.has_perm('role.manage'));
create policy rp_delete on public.role_permissions for delete to authenticated using (public.has_perm('role.manage') and role_id <> 'ADMIN');

-- 3.2 Người dùng: ai cũng xem được danh bạ (tên, chức danh để chọn người ký); chỉ user.manage tạo/sửa
create policy users_select on public.users for select to authenticated using (public.app_uid() is not null);
create policy users_insert on public.users for insert to authenticated with check (public.has_perm('user.manage'));
create policy users_update on public.users for update to authenticated using (public.has_perm('user.manage')) with check (public.has_perm('user.manage'));

-- 3.3 Lịch sử đăng nhập: xem của mình; quản trị người dùng xem tất cả. Chỉ ghi qua hàm record_login_*
create policy lh_select on public.login_history for select to authenticated
  using (user_id = public.app_uid() or public.has_perm('user.manage'));

-- 3.4 Tài liệu
create policy docs_select on public.documents for select to authenticated using (public.can_view_doc(id));
create policy docs_insert on public.documents for insert to authenticated
  with check (public.has_perm('doc.upload') and owner_id = public.app_uid());
create policy docs_update on public.documents for update to authenticated   -- chủ sở hữu, quản lý toàn bộ, hoặc người ký (đổi trạng thái)
  using (public.can_manage_doc(id) or public.is_doc_signer(id, true))
  with check (public.can_manage_doc(id) or public.is_doc_signer(id, true));
create policy docs_delete on public.documents for delete to authenticated using (public.can_delete_doc(id));

create policy rec_select on public.document_recipients for select to authenticated using (public.can_view_doc(doc_id));
create policy rec_insert on public.document_recipients for insert to authenticated with check (public.can_manage_doc(doc_id));
create policy rec_delete on public.document_recipients for delete to authenticated using (public.can_manage_doc(doc_id));

create policy acc_select on public.document_access for select to authenticated using (public.can_view_doc(doc_id));
create policy acc_insert on public.document_access for insert to authenticated
  with check (public.has_perm('doc.view_all') or (public.is_doc_owner(doc_id) and public.has_perm('doc.share')));
create policy acc_delete on public.document_access for delete to authenticated
  using (public.has_perm('doc.view_all') or (public.is_doc_owner(doc_id) and public.has_perm('doc.share')));

-- 3.5 Lịch sử xử lý: ai xem được tài liệu thì xem được lịch sử; chỉ ghi dưới tên chính mình
create policy hist_select on public.signing_history for select to authenticated using (public.can_view_doc(doc_id));
create policy hist_insert on public.signing_history for insert to authenticated
  with check (user_id = public.app_uid() and public.can_view_doc(doc_id));
create policy hist_delete on public.signing_history for delete to authenticated using (public.can_delete_doc(doc_id));

-- 3.6 Mẫu trình ký: mọi người xem (để dùng khi trình ký); tạo cần tpl.manage; sửa/xóa theo can_edit_tpl
create policy tpl_select on public.signing_templates for select to authenticated using (public.app_uid() is not null);
create policy tpl_insert on public.signing_templates for insert to authenticated
  with check (public.has_perm('tpl.manage') and creator_id = public.app_uid());
create policy tpl_update on public.signing_templates for update to authenticated using (public.can_edit_tpl(id)) with check (public.can_edit_tpl(id));
create policy tpl_delete on public.signing_templates for delete to authenticated using (public.can_edit_tpl(id));

create policy tst_select on public.template_stages for select to authenticated using (public.app_uid() is not null);
create policy tst_insert on public.template_stages for insert to authenticated with check (public.can_edit_tpl(template_id));
create policy tst_update on public.template_stages for update to authenticated using (public.can_edit_tpl(template_id)) with check (public.can_edit_tpl(template_id));
create policy tst_delete on public.template_stages for delete to authenticated using (public.can_edit_tpl(template_id));

create policy tsp_select on public.template_steps for select to authenticated using (public.app_uid() is not null);
create policy tsp_insert on public.template_steps for insert to authenticated with check (public.can_edit_tpl(template_id));
create policy tsp_update on public.template_steps for update to authenticated using (public.can_edit_tpl(template_id)) with check (public.can_edit_tpl(template_id));
create policy tsp_delete on public.template_steps for delete to authenticated using (public.can_edit_tpl(template_id));

-- 3.7 Yêu cầu trình ký: xem nếu xem được tài liệu; tạo khi có req.submit và là chủ tài liệu;
--     người trình (hủy) và người ký (ký / từ chối) được cập nhật
create policy req_select on public.signing_requests for select to authenticated using (public.can_view_doc(doc_id));
create policy req_insert on public.signing_requests for insert to authenticated
  with check (public.has_perm('req.submit') and submitter_id = public.app_uid() and public.is_doc_owner(doc_id));
create policy req_update on public.signing_requests for update to authenticated
  using (submitter_id = public.app_uid() or public.is_req_signer(id))
  with check (submitter_id = public.app_uid() or public.is_req_signer(id));

create policy rst_select on public.signing_stages for select to authenticated using (public.can_view_doc(public.req_doc(request_id)));
create policy rst_insert on public.signing_stages for insert to authenticated with check (public.is_req_submitter(request_id));

create policy rsp_select on public.signing_steps for select to authenticated using (public.can_view_doc(public.req_doc(request_id)));
create policy rsp_insert on public.signing_steps for insert to authenticated with check (public.is_req_submitter(request_id));
create policy rsp_update on public.signing_steps for update to authenticated
  using (public.is_req_submitter(request_id) or public.is_req_signer(request_id))
  with check (public.is_req_submitter(request_id) or public.is_req_signer(request_id));

-- 3.8 Vị trí chữ ký: chỉ chính người ký đặt chữ ký của mình, khi bước của mình đang chờ ký
create policy pl_select on public.signature_placements for select to authenticated using (public.can_view_doc(public.req_doc(request_id)));
create policy pl_insert on public.signature_placements for insert to authenticated
  with check (user_id = public.app_uid() and public.has_perm('sign.sign') and exists (
    select 1 from public.signing_steps s where s.request_id = signature_placements.request_id
      and s.step_order = signature_placements.step_order and s.user_id = public.app_uid()));

-- 3.9 Chữ ký cá nhân: mỗi người chỉ thấy và quản lý chữ ký của mình (cần sig.manage)
create policy sig_select on public.signatures for select to authenticated using (user_id = public.app_uid());
create policy sig_insert on public.signatures for insert to authenticated with check (user_id = public.app_uid() and public.has_perm('sig.manage'));
create policy sig_update on public.signatures for update to authenticated using (user_id = public.app_uid() and public.has_perm('sig.manage')) with check (user_id = public.app_uid());
create policy sig_delete on public.signatures for delete to authenticated using (user_id = public.app_uid() and public.has_perm('sig.manage') and not is_active);

-- 3.10 Thông báo: chỉ xem / đánh dấu đã đọc thông báo của mình.
--      Ai đăng nhập cũng được TẠO thông báo cho người khác (sự kiện nghiệp vụ: trình ký, ký, từ chối...)
create policy noti_select on public.notifications for select to authenticated using (user_id = public.app_uid());
create policy noti_insert on public.notifications for insert to authenticated with check (public.app_uid() is not null);
create policy noti_update on public.notifications for update to authenticated using (user_id = public.app_uid()) with check (user_id = public.app_uid());

-- 3.11 Email nhắc nhở: xem email của mình; quản trị người dùng xem tất cả
create policy mail_select on public.email_reminders for select to authenticated
  using (user_id = public.app_uid() or public.has_perm('user.manage'));
create policy mail_insert on public.email_reminders for insert to authenticated with check (public.app_uid() is not null);

-- ---------------------------------------------------------------------
-- 4. STORAGE: tệp nằm trong thư mục <mã tài liệu>/...
-- ---------------------------------------------------------------------
drop policy if exists "docflow read files"   on storage.objects;
drop policy if exists "docflow upload files" on storage.objects;
drop policy if exists "docflow delete files" on storage.objects;
create policy "docflow read files" on storage.objects for select to authenticated
  using (bucket_id = 'documents' and public.can_view_doc(split_part(name, '/', 1)));
create policy "docflow upload files" on storage.objects for insert to authenticated
  with check (bucket_id = 'documents' and public.has_perm('doc.upload')
    and (not public.doc_exists(split_part(name, '/', 1)) or public.can_manage_doc(split_part(name, '/', 1))));
create policy "docflow delete files" on storage.objects for delete to authenticated
  using (bucket_id = 'documents' and public.can_manage_doc(split_part(name, '/', 1)));

-- ---------------------------------------------------------------------
-- 5. CHỐNG TRÙNG THÔNG BÁO / EMAIL
--    Người dùng không còn thấy thông báo của người khác, nên trình duyệt không
--    tự kiểm tra trùng được → CSDL bỏ qua bản ghi trùng (cùng người nhận + dedupe_key).
-- ---------------------------------------------------------------------
create or replace function public.skip_duplicate_dedupe()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  if new.dedupe_key is not null and exists (
       select 1 from public.notifications where tg_table_name = 'notifications' and user_id = new.user_id and dedupe_key = new.dedupe_key
       union all
       select 1 from public.email_reminders where tg_table_name = 'email_reminders' and user_id = new.user_id and dedupe_key = new.dedupe_key) then
    return null;   -- bỏ qua, không báo lỗi
  end if;
  return new;
end $$;
drop trigger if exists notifications_dedupe on public.notifications;
create trigger notifications_dedupe before insert on public.notifications for each row execute function public.skip_duplicate_dedupe();
drop trigger if exists email_reminders_dedupe on public.email_reminders;
create trigger email_reminders_dedupe before insert on public.email_reminders for each row execute function public.skip_duplicate_dedupe();

-- ---------------------------------------------------------------------
-- 6. BỔ SUNG ẢNH CHỮ KÝ CHO CÁC VỊ TRÍ KÝ CŨ
--    Người dùng không còn xem được bảng chữ ký của người khác, nên tài liệu đã
--    ký phải tự mang theo bản chụp chữ ký (sig_kind, sig_data).
-- ---------------------------------------------------------------------
update public.signature_placements p
set signature_id = s.id, sig_kind = s.kind, sig_data = s.data
from public.signatures s
where p.sig_kind is null and s.user_id = p.user_id and s.is_active;
