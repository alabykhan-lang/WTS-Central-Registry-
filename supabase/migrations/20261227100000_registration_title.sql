-- Staff registration Title (Miss/Mrs/Mr): stored on the registration,
-- shown in Pending review, carried into the staff profile on approval.
-- Existing accounts and older Pending rows keep title null (name only).

alter table public.school_staff_registrations
  add column if not exists title text;
alter table public.staff_attendance_profiles
  add column if not exists title text;

do $c$
begin
  if not exists (select 1 from pg_constraint where conname='school_staff_registrations_title_check') then
    alter table public.school_staff_registrations
      add constraint school_staff_registrations_title_check
      check (title is null or title in ('Miss','Mrs','Mr'));
  end if;
  if not exists (select 1 from pg_constraint where conname='staff_attendance_profiles_title_check') then
    alter table public.staff_attendance_profiles
      add constraint staff_attendance_profiles_title_check
      check (title is null or title in ('Miss','Mrs','Mr'));
  end if;
end;
$c$;

create or replace function public.school_staff_public_registration_submit(p_payload jsonb)
returns jsonb language plpgsql security definer set search_path=pg_catalog,extensions,public as $f$
declare
 t text:=trim(p_payload->>'title');
 n text:=trim(p_payload->>'fullName');
 e text:=lower(regexp_replace(p_payload->>'email','^[[:space:]]+|[[:space:]]+$','','g'));
 pw text:=p_payload->>'password';
 rid uuid;
begin
 if jsonb_typeof(p_payload->'title') is distinct from 'string' or t not in ('Miss','Mrs','Mr') then return jsonb_build_object('ok',false,'code','TITLE_REQUIRED'); end if;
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
 insert into public.school_staff_registrations(title,full_name,email,initial_password_hash,registration_status,request_fingerprint)
 values(t,n,e,extensions.crypt(pw,extensions.gen_salt('bf',12)),'pending',md5(e)) returning id into rid;
 insert into public.school_registry_audit(actor_type,actor_id,action,entity_type,entity_id,details)
 values('self_service','public','staff.registration_submitted','school_staff_registration',rid::text,jsonb_build_object('status','pending','title',t));
 return jsonb_build_object('ok',true,'code','STAFF_REGISTRATION_PENDING','status','pending');
end;
$f$;

-- Pending list + self profile reads return title; approval carries it.
do $m$
declare d text;
begin
  d:=pg_get_functiondef('public.school_registry_read_v2_unrestricted(uuid,text,text,jsonb)'::regprocedure);
  if strpos(d,$q$'id',r.id,'full_name',r.full_name$q$)=0 then raise exception 'registrations read drift'; end if;
  d:=replace(d,$q$'id',r.id,'full_name',r.full_name$q$,$q$'id',r.id,'title',r.title,'full_name',r.full_name$q$);
  if strpos(d,'s.staff_number,s.full_name,s.email')>0 then
    d:=replace(d,'s.staff_number,s.full_name,s.email','s.staff_number,s.title,s.full_name,s.email');
  end if;
  execute d;

  d:=pg_get_functiondef('public.school_registry_profile_session_api_legacy(uuid,text,text,text,uuid,text,text,text,uuid,uuid)'::regprocedure);
  if strpos(d,$q$'full_name', v_staff.full_name,$q$)=0 then raise exception 'profile read drift'; end if;
  execute replace(d,$q$'full_name', v_staff.full_name,$q$,$q$'title', v_staff.title,
          'full_name', v_staff.full_name,$q$);

  d:=pg_get_functiondef('wts_internal.school_registry_approve_registration_v2(uuid,uuid,jsonb)'::regprocedure);
  if strpos(d,'insert into public.staff_attendance_profiles(')=0
     or strpos(d,'v_registration.full_name,v_registration.email,v_registration.phone,')=0
     then raise exception 'approval drift'; end if;
  d:=replace(d,'insert into public.staff_attendance_profiles(
    full_name,','insert into public.staff_attendance_profiles(
    title,full_name,');
  if strpos(d,'title,full_name,')=0 then raise exception 'approval columns drift'; end if;
  execute replace(d,'v_registration.full_name,v_registration.email,v_registration.phone,',
                    'v_registration.title,v_registration.full_name,v_registration.email,v_registration.phone,');
end;
$m$;
