-- A password only has to be seven characters long now. The old rule demanded
-- ten with a capital, a small letter and a number, and the recovery, activation
-- and registration functions all still carried it. Every function below is
-- replaced as it last stood, with only that check loosened: length seven to
-- 512, no character class. Applied migrations are left untouched.


create or replace function public.school_identity_change_password(
  p_login text,
  p_current_password text,
  p_new_password text
)
returns jsonb
language plpgsql
security definer
set search_path to 'pg_catalog', 'extensions', 'public'
as $function$
declare
  v_credential public.school_identity_credentials%rowtype;
begin
  if length(coalesce(p_new_password,'')) < 7 or length(coalesce(p_new_password,'')) > 512 then
    return jsonb_build_object('ok',false,'code','PASSWORD_REQUIREMENTS_NOT_MET');
  end if;

  select c.* into v_credential
  from public.school_identity_credentials c
  join public.school_identity_accounts i on i.id=c.identity_account_id
  left join public.staff_attendance_profiles s on s.central_person_id=c.person_id
  where lower(c.login_name)=lower(trim(p_login))
     or lower(coalesce(i.login_email,''))=lower(trim(p_login))
     or lower(coalesce(s.email,''))=lower(trim(p_login))
  limit 1 for update of c;
  if not found or v_credential.password_hash is null or v_credential.credential_status<>'active' or crypt(p_current_password,v_credential.password_hash)<>v_credential.password_hash then
    return jsonb_build_object('ok',false,'code','INVALID_CURRENT_PASSWORD');
  end if;

  if not exists(
    select 1
    from public.school_identity_accounts i
    join public.school_people p on p.id=i.person_id
    join public.staff_attendance_profiles s on s.central_person_id=p.id
    where i.id=v_credential.identity_account_id
      and i.account_status='active'
      and p.person_status='active'
      and s.registration_status='active'
      and s.employment_status='active'
  ) then
    return jsonb_build_object('ok',false,'code','ACCOUNT_NOT_ACTIVE');
  end if;

  update public.school_identity_credentials
  set password_hash=crypt(p_new_password,gen_salt('bf',12)),
      must_change_password=false,
      failed_attempts=0,
      locked_until=null,
      password_changed_at=now(),
      updated_at=now()
  where id=v_credential.id;

  update public.school_identity_accounts
  set metadata=case
      when metadata ? 'bootstrap_recovery_issued_at' then metadata||jsonb_build_object(
        'bootstrap_recovery_status','completed',
        'bootstrap_recovery_completed_at',now()
      )
      else metadata
    end,
    updated_at=now()
  where id=v_credential.identity_account_id;

  update public.attendance_admin_clients
  set status='suspended',
      session_expires_at=null,
      secret_hash=encode(digest(encode(gen_random_bytes(32),'hex'),'sha256'),'hex'),
      updated_at=now()
  where central_person_id=v_credential.person_id;

  return jsonb_build_object('ok',true,'code','PASSWORD_CHANGED','login_name',v_credential.login_name,'login_again',true);
end;
$function$;


create or replace function public.school_identity_recovery_consume(
  p_token text,
  p_new_password text
)
returns jsonb
language plpgsql
security definer
set search_path to 'pg_catalog', 'extensions', 'public'
as $function$
declare
  v_token public.school_identity_recovery_tokens%rowtype;
  v_account public.school_identity_accounts%rowtype;
  v_staff public.staff_attendance_profiles%rowtype;
  v_credential public.school_identity_credentials%rowtype;
  v_credential_id uuid;
  v_login_name text;
  v_before jsonb;
begin
  if length(coalesce(p_token, '')) < 32 or length(coalesce(p_token, '')) > 256 then
    return jsonb_build_object('ok', false, 'code', 'RECOVERY_TOKEN_INVALID');
  end if;
  if length(coalesce(p_new_password, '')) < 7 or length(coalesce(p_new_password, '')) > 512 then
    return jsonb_build_object('ok', false, 'code', 'PASSWORD_REQUIREMENTS_NOT_MET');
  end if;

  select * into v_token
  from public.school_identity_recovery_tokens
  where token_hash = encode(digest(p_token, 'sha256'), 'hex')
  for update;
  if not found then return jsonb_build_object('ok', false, 'code', 'RECOVERY_TOKEN_INVALID'); end if;
  if v_token.token_status not in ('issued', 'delivered') then
    return jsonb_build_object('ok', false, 'code', 'RECOVERY_TOKEN_ALREADY_USED');
  end if;
  if v_token.expires_at <= now() then
    update public.school_identity_recovery_tokens set token_status = 'expired', updated_at = now() where id = v_token.id;
    return jsonb_build_object('ok', false, 'code', 'RECOVERY_TOKEN_EXPIRED');
  end if;

  select * into v_account from public.school_identity_accounts where id = v_token.identity_account_id for update;
  if not found then return jsonb_build_object('ok', false, 'code', 'IDENTITY_ACCOUNT_NOT_FOUND'); end if;
  select * into v_staff from public.staff_attendance_profiles where central_person_id = v_token.person_id limit 1;
  if not found or v_account.account_status <> 'active' or v_staff.registration_status <> 'active' or v_staff.employment_status <> 'active' then
    return jsonb_build_object('ok', false, 'code', 'ACCOUNT_NOT_ACTIVE');
  end if;

  select * into v_credential
  from public.school_identity_credentials
  where identity_account_id = v_account.id
  for update;
  if found then
    v_before := jsonb_build_object(
      'credential_status', v_credential.credential_status,
      'must_change_password', v_credential.must_change_password,
      'failed_attempts', v_credential.failed_attempts,
      'locked_until', v_credential.locked_until
    );
  else
    v_before := '{}'::jsonb;
  end if;
  v_login_name := coalesce(v_credential.login_name, v_staff.staff_number, v_account.login_email);

  insert into public.school_identity_credentials(
    identity_account_id, person_id, login_name, password_hash, credential_status,
    must_change_password, failed_attempts, locked_until, password_changed_at, updated_at
  ) values (
    v_account.id, v_account.person_id, v_login_name, crypt(p_new_password, gen_salt('bf', 12)), 'active',
    false, 0, null, now(), now()
  )
  on conflict (identity_account_id) do update set
    person_id = excluded.person_id,
    login_name = excluded.login_name,
    password_hash = excluded.password_hash,
    credential_status = 'active',
    must_change_password = false,
    failed_attempts = 0,
    locked_until = null,
    password_changed_at = now(),
    updated_at = now()
  returning id into v_credential_id;

  update public.school_identity_accounts
  set metadata = metadata || jsonb_build_object(
      case when v_token.purpose = 'activation' then 'last_activation_completed_at' else 'last_password_reset_completed_at' end,
      now()
    ), updated_at = now()
  where id = v_account.id;

  if v_token.purpose = 'activation' then
    update public.staff_attendance_profiles
    set activated_at = coalesce(activated_at, now()), updated_at = now()
    where id = v_staff.id;
  end if;

  update public.attendance_admin_clients
  set status = 'suspended', session_expires_at = null,
      secret_hash = encode(digest(encode(gen_random_bytes(32), 'hex'), 'sha256'), 'hex'), updated_at = now()
  where central_person_id = v_account.person_id;

  update public.school_identity_recovery_tokens
  set token_status = 'used', used_at = now(), updated_at = now()
  where id = v_token.id;

  insert into public.school_registry_audit(
    actor_type, actor_id, action, entity_type, entity_id, request_id,
    before_data, after_data, details
  ) values (
    'self_service', 'recovery',
    case when v_token.purpose = 'activation' then 'identity.activation_completed' else 'identity.password_reset_completed' end,
    'identity_credential', v_credential_id::text, gen_random_uuid(),
    v_before,
    jsonb_build_object('credential_status', 'active', 'must_change_password', false, 'sessions_revoked', true),
    jsonb_build_object('person_id', v_account.person_id, 'purpose', v_token.purpose, 'token_id', v_token.id)
  );

  return jsonb_build_object(
    'ok', true, 'code', case when v_token.purpose = 'activation' then 'STAFF_ACCOUNT_ACTIVATED' else 'PASSWORD_RESET_COMPLETED' end,
    'purpose', v_token.purpose, 'staff_number', v_staff.staff_number
  );
exception
  when others then return jsonb_build_object('ok', false, 'code', 'RECOVERY_COMPLETION_FAILED');
end;
$function$;


create or replace function public.school_identity_management_code_consume(
  p_login text,
  p_purpose text,
  p_code text,
  p_new_password text
)
returns jsonb
language plpgsql
security definer
set search_path to 'pg_catalog', 'extensions', 'public'
as $function$
declare
  v_login text := trim(coalesce(p_login, ''));
  v_purpose text := lower(trim(coalesce(p_purpose, '')));
  v_normalized_code text := upper(regexp_replace(trim(coalesce(p_code, '')), '[^A-Za-z0-9]', '', 'g'));
  v_staff public.staff_attendance_profiles%rowtype;
  v_account public.school_identity_accounts%rowtype;
  v_code public.school_identity_management_codes%rowtype;
  v_credential public.school_identity_credentials%rowtype;
  v_credential_id uuid;
  v_login_name text;
  v_before jsonb;
begin
  if length(v_login) = 0 or length(v_login) > 254
     or v_purpose not in ('activation', 'password_reset')
     or v_normalized_code !~ '^WTS[0-9A-F]{16}$'
     or length(coalesce(p_new_password, '')) < 7
     or length(coalesce(p_new_password, '')) > 512 then
    return jsonb_build_object('ok', false, 'code', 'MANAGEMENT_CODE_INVALID');
  end if;

  select s.* into v_staff
  from public.staff_attendance_profiles s
  join public.school_identity_accounts i on i.person_id = s.central_person_id
  join public.school_people p on p.id = s.central_person_id
  where p.person_status = 'active'
    and s.registration_status = 'active'
    and s.employment_status = 'active'
    and i.account_status = 'active'
    and (
      lower(coalesce(s.staff_number, '')) = lower(v_login)
      or lower(coalesce(s.email, '')) = lower(v_login)
      or lower(coalesce(i.login_email, '')) = lower(v_login)
    )
  order by case when lower(coalesce(s.staff_number, '')) = lower(v_login) then 0 else 1 end
  limit 1;
  if not found or v_staff.central_person_id is null then
    return jsonb_build_object('ok', false, 'code', 'MANAGEMENT_CODE_INVALID');
  end if;

  select i.* into v_account
  from public.school_identity_accounts i
  where i.person_id = v_staff.central_person_id
    and i.account_status = 'active'
  for update;
  if not found then
    return jsonb_build_object('ok', false, 'code', 'MANAGEMENT_CODE_INVALID');
  end if;

  select c.* into v_code
  from public.school_identity_management_codes c
  where c.identity_account_id = v_account.id
    and c.person_id = v_account.person_id
    and c.purpose = v_purpose
    and c.used_at is null
    and c.revoked_at is null
  order by c.issued_at desc
  limit 1
  for update;
  if not found then
    return jsonb_build_object('ok', false, 'code', 'MANAGEMENT_CODE_INVALID');
  end if;
  if v_code.expires_at <= now() then
    update public.school_identity_management_codes
    set revoked_at = now(), updated_at = now()
    where id = v_code.id;
    return jsonb_build_object('ok', false, 'code', 'MANAGEMENT_CODE_INVALID');
  end if;

  if v_code.code_hash <> encode(digest(v_normalized_code, 'sha256'), 'hex') then
    update public.school_identity_management_codes
    set attempt_count = least(attempt_count + 1, 5),
        revoked_at = case when attempt_count >= 4 then now() else revoked_at end,
        updated_at = now()
    where id = v_code.id;
    return jsonb_build_object('ok', false, 'code', 'MANAGEMENT_CODE_INVALID');
  end if;

  select c.* into v_credential
  from public.school_identity_credentials c
  where c.identity_account_id = v_account.id
  for update;
  if found then
    v_before := jsonb_build_object(
      'credential_status', v_credential.credential_status,
      'must_change_password', v_credential.must_change_password,
      'failed_attempts', v_credential.failed_attempts,
      'locked_until', v_credential.locked_until
    );
  else
    v_before := '{}'::jsonb;
  end if;
  v_login_name := coalesce(v_credential.login_name, v_staff.staff_number, v_account.login_email);

  insert into public.school_identity_credentials(
    identity_account_id,
    person_id,
    login_name,
    password_hash,
    credential_status,
    must_change_password,
    failed_attempts,
    locked_until,
    password_changed_at,
    updated_at
  ) values (
    v_account.id,
    v_account.person_id,
    v_login_name,
    crypt(p_new_password, gen_salt('bf', 12)),
    'active',
    false,
    0,
    null,
    now(),
    now()
  )
  on conflict (identity_account_id) do update set
    person_id = excluded.person_id,
    login_name = excluded.login_name,
    password_hash = excluded.password_hash,
    credential_status = 'active',
    must_change_password = false,
    failed_attempts = 0,
    locked_until = null,
    password_changed_at = now(),
    updated_at = now()
  returning id into v_credential_id;

  update public.school_identity_accounts
  set metadata = metadata || jsonb_build_object(
      case when v_purpose = 'activation'
        then 'last_management_activation_completed_at'
        else 'last_management_password_reset_completed_at'
      end,
      now()
    ),
    updated_at = now()
  where id = v_account.id;

  if v_purpose = 'activation' then
    update public.staff_attendance_profiles
    set activated_at = coalesce(activated_at, now()), updated_at = now()
    where id = v_staff.id;
  end if;

  perform wts_internal.revoke_identity_sessions(v_account.person_id, 'MANAGEMENT_RECOVERY_CODE_CONSUMED');
  update public.attendance_admin_clients
  set status = 'suspended',
      session_expires_at = null,
      secret_hash = encode(digest(encode(gen_random_bytes(32), 'hex'), 'sha256'), 'hex'),
      updated_at = now()
  where central_person_id = v_account.person_id;

  update public.school_identity_management_codes
  set used_at = now(), updated_at = now()
  where id = v_code.id and used_at is null and revoked_at is null;

  insert into public.school_registry_audit(
    actor_type,
    actor_id,
    action,
    entity_type,
    entity_id,
    request_id,
    before_data,
    after_data,
    details
  ) values (
    'self_service',
    'management_code',
    case when v_purpose = 'activation'
      then 'identity.activation_completed'
      else 'identity.password_reset_completed'
    end,
    'identity_credential',
    v_credential_id::text,
    gen_random_uuid(),
    v_before,
    jsonb_build_object(
      'credential_status', 'active',
      'must_change_password', false,
      'failed_attempts', 0,
      'locked_until', null,
      'sessions_revoked', true
    ),
    jsonb_build_object(
      'person_id', v_account.person_id,
      'purpose', v_purpose,
      'management_code_id', v_code.id,
      'code_issuer_person_id', v_code.issued_by_person_id
    )
  );

  return jsonb_build_object(
    'ok', true,
    'code', case when v_purpose = 'activation'
      then 'STAFF_ACCOUNT_ACTIVATED'
      else 'PASSWORD_RESET_COMPLETED'
    end,
    'purpose', v_purpose,
    'staff_number', v_staff.staff_number
  );
exception
  when others then
    return jsonb_build_object('ok', false, 'code', 'MANAGEMENT_CODE_COMPLETION_FAILED');
end;
$function$;


CREATE OR REPLACE FUNCTION public.school_staff_public_registration_submit(p_payload jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'extensions', 'public'
AS $function$
declare
  v_name text := trim(coalesce(p_payload ->> 'fullName', ''));
  v_email text := lower(trim(coalesce(p_payload ->> 'email', '')));
  v_phone text := nullif(trim(coalesce(p_payload ->> 'phone', '')), '');
  v_whatsapp text := nullif(trim(coalesce(p_payload ->> 'whatsappNumber', '')), '');
  v_address text := nullif(trim(coalesce(p_payload ->> 'address', '')), '');
  v_emergency text := nullif(trim(coalesce(p_payload ->> 'emergencyContact', '')), '');
  v_photo text := nullif(trim(coalesce(p_payload ->> 'photo', '')), '');
  v_password text := coalesce(p_payload ->> 'password', '');
  v_fingerprint text;
  v_registration_id uuid;
  v_result_user_id uuid;
  v_person_id uuid;
  v_staff_id uuid;
  v_staff_number text;
  v_account_id uuid;
begin
  if v_name is null or length(v_name) < 2 or length(v_name) > 160 then return jsonb_build_object('ok',false,'code','FULL_NAME_REQUIRED'); end if;
  if v_email is null or length(v_email) > 254 or v_email !~ '^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$' then return jsonb_build_object('ok',false,'code','VALID_EMAIL_REQUIRED'); end if;
  if v_phone is null or length(v_phone) < 7 or length(v_phone) > 40 then return jsonb_build_object('ok',false,'code','PHONE_REQUIRED'); end if;
  if v_whatsapp is not null and length(v_whatsapp) > 40 then return jsonb_build_object('ok',false,'code','WHATSAPP_NUMBER_INVALID'); end if;
  if v_photo is not null and (length(v_photo) > 260000 or v_photo !~ '^data:image/[a-zA-Z0-9.+-]+;base64,') then return jsonb_build_object('ok',false,'code','PHOTOGRAPH_INVALID'); end if;
  if length(v_password) < 7 or length(v_password) > 512 then
    return jsonb_build_object('ok',false,'code','PASSWORD_REQUIREMENTS_NOT_MET');
  end if;
  v_fingerprint := md5(lower(v_name)||'|'||coalesce(v_email,'')||'|'||coalesce(v_phone,'')||'|'||coalesce(v_whatsapp,''));
  
  perform pg_advisory_xact_lock(hashtext(v_fingerprint));

  if exists (
    select 1 from public.staff_attendance_profiles s
    where s.registration_status in ('active','pending','suspended')
      and (lower(coalesce(s.email,''))=v_email or s.phone=v_phone or (v_whatsapp is not null and s.whatsapp_number=v_whatsapp))
  ) or exists (
    select 1 from public.school_staff_registrations r
    where r.registration_status in ('pending','under_review','approved')
      and (lower(coalesce(r.email,''))=v_email or r.phone=v_phone or (v_whatsapp is not null and r.whatsapp_number=v_whatsapp))
  ) then return jsonb_build_object('ok',true,'code','STAFF_REGISTRATION_ALREADY_ON_FILE'); end if;

  insert into public.school_staff_registrations(
    full_name,email,phone,whatsapp_number,address,emergency_contact,photo_data,
    initial_password_hash,registration_status,request_fingerprint
  ) values (
    v_name,v_email,v_phone,v_whatsapp,v_address,v_emergency,v_photo,
    crypt(v_password,gen_salt('bf',12)),'approved',v_fingerprint
  ) returning id into v_registration_id;

  insert into public.school_people(
    full_name,primary_email,primary_phone,photo_path,person_status,metadata
  ) values (
    v_name,v_email,v_phone,v_photo,'active',
    jsonb_build_object('created_from','staff_self_registration','registration_id',v_registration_id)
  ) returning id into v_person_id;

  insert into public.staff_attendance_profiles(
    full_name,email,phone,address,staff_category,department,designation,
    photo,emergency_contact,employment_status,attendance_required,metadata,
    registration_source,registration_status,activated_at,central_person_id,
    whatsapp_number,preferred_language
  ) values (
    v_name,v_email,v_phone,v_address,'teaching',null,'Teacher',
    v_photo,v_emergency,'active',true,
    jsonb_build_object('created_from','staff_self_registration','registration_id',v_registration_id,'emergency_contact',v_emergency),
    'self_registration','active',now(),v_person_id,v_whatsapp,'en'
  ) returning id,staff_number into v_staff_id,v_staff_number;

  update public.school_staff_registrations
  set approved_staff_id=v_staff_id, updated_at=now()
  where id=v_registration_id;

  insert into public.school_identity_accounts(
    person_id,login_email,account_status,identity_source,metadata
  ) values (
    v_person_id,v_email,'active','central_registry',
    jsonb_build_object('approved_from','staff_self_registration','registration_id',v_registration_id)
  ) returning id into v_account_id;

  insert into public.school_identity_credentials(
    identity_account_id,person_id,login_name,password_hash,credential_status,
    must_change_password,failed_attempts,locked_until,password_changed_at,updated_at
  ) values (
    v_account_id,v_person_id,v_staff_number,crypt(v_password,gen_salt('bf',12)),'active',
    false,0,null,now(),now()
  );

  -- Results identity link last: linking user_profile_id too early makes a
  -- staff-profile trigger auto-create the identity account and collide.
  insert into public.user_profiles(email, full_name, role)
  values (v_email, v_name, 'teacher')
  returning id into v_result_user_id;

  update public.staff_attendance_profiles
  set user_profile_id=v_result_user_id, updated_at=now()
  where id=v_staff_id;

  insert into public.school_registry_audit(
    actor_type,actor_id,action,entity_type,entity_id,details
  ) values (
    'person','system','staff.registration_auto_approved',
    'staff_attendance_profile',v_staff_id::text,
    jsonb_build_object('registration_id',v_registration_id,'staff_number',v_staff_number,'person_id',v_person_id)
  );

  return jsonb_build_object('ok',true,'code','STAFF_REGISTRATION_SUBMITTED','registration_id',v_registration_id,'staff_number',v_staff_number,'result_user_created',v_result_user_id is not null);
end;
$function$;


create or replace function public.school_identity_password_reset_by_staff_record(
  p_login text,
  p_contact text,
  p_new_password text
)
returns jsonb
language plpgsql
security definer
set search_path to 'pg_catalog', 'extensions', 'public'
as $function$
declare
  v_login text := lower(trim(coalesce(p_login,'')));
  v_contact text := lower(trim(coalesce(p_contact,'')));
  v_phone text := regexp_replace(coalesce(p_contact,''),'[^0-9]','','g');
  v_staff public.staff_attendance_profiles%rowtype;
  v_account public.school_identity_accounts%rowtype;
  v_credential public.school_identity_credentials%rowtype;
  v_request_id uuid := gen_random_uuid();
begin
  if v_login='' or length(v_login)>254 or v_contact='' or length(v_contact)>254 then
    return jsonb_build_object('ok',false,'code','STAFF_RECORD_VERIFICATION_FAILED');
  end if;
  if length(coalesce(p_new_password,'')) < 7 or length(coalesce(p_new_password,'')) > 512 then
    return jsonb_build_object('ok',false,'code','PASSWORD_REQUIREMENTS_NOT_MET');
  end if;
  perform pg_advisory_xact_lock(hashtext(v_login||'|'||v_contact));
  select s.* into v_staff
  from public.staff_attendance_profiles s
  join public.school_people p on p.id=s.central_person_id
  join public.school_identity_accounts i on i.person_id=s.central_person_id
  where (lower(coalesce(s.staff_number,''))=v_login or lower(coalesce(s.email,''))=v_login or lower(coalesce(i.login_email,''))=v_login)
    and (
      lower(coalesce(s.email,''))=v_contact
      or (length(v_phone)>=10 and right(regexp_replace(coalesce(s.phone,''),'[^0-9]','','g'),10)=right(v_phone,10))
    )
    and s.registration_status='active' and s.employment_status='active'
    and p.person_status='active' and i.account_status='active'
  limit 1;
  if not found or v_staff.central_person_id is null then return jsonb_build_object('ok',false,'code','STAFF_RECORD_VERIFICATION_FAILED'); end if;
  select * into v_account from public.school_identity_accounts where person_id=v_staff.central_person_id and account_status='active' for update;
  select * into v_credential from public.school_identity_credentials where identity_account_id=v_account.id for update;
  if found and v_credential.locked_until is not null and v_credential.locked_until>now() then return jsonb_build_object('ok',false,'code','ACCOUNT_TEMPORARILY_LOCKED'); end if;
  insert into public.school_identity_credentials(
    identity_account_id,person_id,login_name,password_hash,credential_status,
    must_change_password,failed_attempts,locked_until,password_changed_at,updated_at
  ) values (
    v_account.id,v_account.person_id,v_staff.staff_number,crypt(p_new_password,gen_salt('bf',12)),
    'active',false,0,null,now(),now()
  )
  on conflict(identity_account_id) do update set
    person_id=excluded.person_id,login_name=excluded.login_name,password_hash=excluded.password_hash,
    credential_status='active',must_change_password=false,failed_attempts=0,locked_until=null,
    password_changed_at=now(),updated_at=now();
  perform wts_internal.revoke_identity_sessions(v_account.person_id,'DIRECT_STAFF_PASSWORD_RESET');
  insert into public.school_registry_audit(actor_type,actor_id,action,entity_type,entity_id,request_id,details)
  values('self_service',v_staff.staff_number,'identity.direct_password_reset','identity_account',v_account.id::text,v_request_id,
    jsonb_build_object('staff_id',v_staff.id,'registered_contact_matched',true,'email_confirmation_sent',false,'activation_key_required',false));
  return jsonb_build_object('ok',true,'code','PASSWORD_RESET_COMPLETED','staff_number',v_staff.staff_number);
exception when others then
  return jsonb_build_object('ok',false,'code','PASSWORD_RESET_FAILED');
end;
$function$;


CREATE OR REPLACE FUNCTION public.school_identity_shared_teacher_code_consume(p_login text, p_code text, p_new_password text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'extensions', 'public'
AS $function$
declare
  v_login text := trim(coalesce(p_login, ''));
  v_normalized_code text := upper(regexp_replace(trim(coalesce(p_code, '')), '[^A-Za-z0-9]', '', 'g'));
  v_shared_code_hash constant text := 'aa746159497542a44f6d29c3e5656b89e0c0d9d0da81cad2518bc2c41e995cbc';
  v_staff public.staff_attendance_profiles%rowtype;
  v_account public.school_identity_accounts%rowtype;
  v_credential public.school_identity_credentials%rowtype;
  v_credential_id uuid;
  v_login_name text;
  v_before jsonb := '{}'::jsonb;
  v_had_credential boolean := false;
  v_request_id uuid := gen_random_uuid();
begin
  if length(v_login) = 0 or length(v_login) > 254
     or v_normalized_code !~ '^[A-Z0-9]{6,64}$'
     or encode(digest(v_normalized_code, 'sha256'), 'hex') <> v_shared_code_hash
     or length(coalesce(p_new_password, '')) < 7
     or length(coalesce(p_new_password, '')) > 512 then
    return jsonb_build_object('ok', false, 'code', 'SHARED_TEACHER_CODE_INVALID');
  end if;

  -- A staff number or either email address identifies the person. Any active
  -- staff role may recover: teaching, management, administration, support.
  select s.* into v_staff
  from public.staff_attendance_profiles s
  join public.school_people p on p.id = s.central_person_id
  join public.school_identity_accounts i on i.person_id = s.central_person_id
  where (
      lower(coalesce(s.staff_number, '')) = lower(v_login)
      or lower(coalesce(s.email, '')) = lower(v_login)
      or lower(coalesce(i.login_email, '')) = lower(v_login)
    )
    and p.person_status = 'active'
    and s.registration_status = 'active'
    and s.employment_status = 'active'
    and i.account_status = 'active'
    and (
      lower(coalesce(s.staff_category, '')) in ('teaching', 'teacher', 'management', 'administrator', 'admin', 'non-teaching')
      or lower(coalesce(s.designation, '')) like '%teacher%'
      or lower(coalesce(s.designation, '')) like '%administrator%'
      or lower(coalesce(s.designation, '')) like '%head%'
    )
  order by s.id
  limit 1;
  if not found or v_staff.central_person_id is null then
    return jsonb_build_object('ok', false, 'code', 'SHARED_TEACHER_CODE_INVALID');
  end if;

  select i.* into v_account
  from public.school_identity_accounts i
  where i.person_id = v_staff.central_person_id
    and i.account_status = 'active'
  for update;
  if not found then
    return jsonb_build_object('ok', false, 'code', 'SHARED_TEACHER_CODE_INVALID');
  end if;

  select c.* into v_credential
  from public.school_identity_credentials c
  where c.identity_account_id = v_account.id
  for update;
  v_had_credential := found;
  if v_had_credential then
    v_before := jsonb_build_object(
      'credential_status', v_credential.credential_status,
      'must_change_password', v_credential.must_change_password,
      'failed_attempts', v_credential.failed_attempts,
      'locked_until', v_credential.locked_until
    );
  end if;

  v_login_name := coalesce(
    nullif(trim(v_credential.login_name), ''),
    v_staff.staff_number,
    v_account.login_email
  );

  insert into public.school_identity_credentials(
    identity_account_id,
    person_id,
    login_name,
    password_hash,
    credential_status,
    must_change_password,
    failed_attempts,
    locked_until,
    password_changed_at,
    updated_at
  ) values (
    v_account.id,
    v_account.person_id,
    v_login_name,
    crypt(p_new_password, gen_salt('bf', 12)),
    'active',
    false,
    0,
    null,
    now(),
    now()
  )
  on conflict (identity_account_id) do update set
    person_id = excluded.person_id,
    login_name = excluded.login_name,
    password_hash = excluded.password_hash,
    credential_status = 'active',
    must_change_password = false,
    failed_attempts = 0,
    locked_until = null,
    password_changed_at = now(),
    updated_at = now()
  returning id into v_credential_id;

  update public.school_identity_accounts
  set metadata = metadata || jsonb_build_object('last_shared_teacher_recovery_at', now()),
      updated_at = now()
  where id = v_account.id;

  update public.staff_attendance_profiles
  set activated_at = coalesce(activated_at, now()),
      updated_at = now()
  where id = v_staff.id;

  perform wts_internal.revoke_identity_sessions(
    v_account.person_id,
    'SHARED_TEACHER_CODE_PASSWORD_CHANGED'
  );

  update public.attendance_admin_clients
  set status = 'suspended',
      session_expires_at = null,
      secret_hash = encode(digest(encode(gen_random_bytes(32), 'hex'), 'sha256'), 'hex'),
      updated_at = now()
  where central_person_id = v_account.person_id;

  insert into public.school_registry_audit(
    actor_type,
    actor_id,
    action,
    entity_type,
    entity_id,
    request_id,
    before_data,
    after_data,
    details
  ) values (
    'self_service',
    'shared_teacher_code',
    case when v_had_credential
      then 'identity.shared_teacher_password_reset_completed'
      else 'identity.shared_teacher_activation_completed'
    end,
    'identity_credential',
    v_credential_id::text,
    v_request_id,
    v_before,
    jsonb_build_object(
      'credential_status', 'active',
      'must_change_password', false,
      'sessions_revoked', true
    ),
    jsonb_build_object(
      'person_id', v_account.person_id,
      'staff_id', v_staff.id,
      'shared_teacher_code', true,
      'raw_code_stored', false
    )
  );

  return jsonb_build_object(
    'ok', true,
    'code', case when v_had_credential
      then 'PASSWORD_RESET_COMPLETED'
      else 'STAFF_ACCOUNT_ACTIVATED'
    end,
    'staff_number', v_staff.staff_number
  );
exception
  when others then
    return jsonb_build_object('ok', false, 'code', 'SHARED_TEACHER_RECOVERY_FAILED');
end;
$function$;

