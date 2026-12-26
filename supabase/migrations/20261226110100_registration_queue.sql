-- Rejected applicants stay on file for reconsideration, not re-registration.
create or replace function public.school_staff_public_registration_submit(p_payload jsonb)
returns jsonb language plpgsql security definer set search_path=pg_catalog,extensions,public as $f$
declare
 n text:=trim(p_payload->>'fullName');
 e text:=lower(regexp_replace(p_payload->>'email','^[[:space:]]+|[[:space:]]+$','','g'));
 pw text:=p_payload->>'password';
 rid uuid;
begin
 if jsonb_typeof(p_payload->'fullName') is distinct from 'string' or length(n) not between 2 and 160 then return jsonb_build_object('ok',false,'code','FULL_NAME_REQUIRED'); end if;
 if jsonb_typeof(p_payload->'email') is distinct from 'string' or length(e)>254 or e !~ '^[^[:space:]@]+@[^[:space:]@]+[.][^[:space:]@]+$' then return jsonb_build_object('ok',false,'code','VALID_EMAIL_REQUIRED'); end if;
 if jsonb_typeof(p_payload->'password') is distinct from 'string' or length(pw) not between 7 and 512 then return jsonb_build_object('ok',false,'code','PASSWORD_REQUIREMENTS_NOT_MET'); end if;
 if p_payload->'confirmPassword' is distinct from p_payload->'password' then return jsonb_build_object('ok',false,'code','PASSWORD_MISMATCH'); end if;
 perform pg_advisory_xact_lock(hashtext(e));
 if exists(select from public.school_staff_registrations where lower(trim(email))=e and registration_status in ('pending','under_review','approved','rejected'))
 or exists(select from public.staff_attendance_profiles where lower(trim(email))=e)
 or exists(select from public.school_identity_accounts where lower(trim(login_email))=e)
 or exists(select from public.user_profiles where lower(trim(email))=e)
 then return jsonb_build_object('ok',false,'code','STAFF_REGISTRATION_ALREADY_ON_FILE'); end if;
 insert into public.school_staff_registrations(full_name,email,initial_password_hash,registration_status,request_fingerprint)
 values(n,e,extensions.crypt(pw,extensions.gen_salt('bf',12)),'pending',md5(e)) returning id into rid;
 insert into public.school_registry_audit(actor_type,actor_id,action,entity_type,entity_id,details)
 values('self_service','public','staff.registration_submitted','school_staff_registration',rid::text,jsonb_build_object('status','pending'));
 return jsonb_build_object('ok',true,'code','STAFF_REGISTRATION_PENDING','status','pending');
end;
$f$;
