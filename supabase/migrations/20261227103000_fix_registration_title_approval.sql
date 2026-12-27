-- Repair staff registration approval after the Title migration.
-- The earlier migration's global replace also prefixed title onto the
-- school_people insert, but school_people has no title column, so every
-- approval failed at runtime with 42601 INSERT has more expressions than
-- target columns. The staff_attendance_profiles insert keeps title.

do $m$
declare d text;
begin
  d:=pg_get_functiondef('wts_internal.school_registry_approve_registration_v2(uuid,uuid,jsonb)'::regprocedure);
  if strpos(d,E'  ) values (\n    v_registration.title,v_registration.full_name,v_registration.email,v_registration.phone,\n    v_registration.photo_data,')>0 then
    d:=replace(d,
      E'  ) values (\n    v_registration.title,v_registration.full_name,v_registration.email,v_registration.phone,\n    v_registration.photo_data,''active'',',
      E'  ) values (\n    v_registration.full_name,v_registration.email,v_registration.phone,\n    v_registration.photo_data,''active'',');
  end if;
  if strpos(d,E'  ) values (\n    v_registration.title,v_registration.full_name,v_registration.email,v_registration.phone,\n    v_registration.photo_data,')>0 then
    raise exception 'approval school_people drift';
  end if;
  if strpos(d,E'  ) values (\n    v_registration.full_name,v_registration.email,v_registration.phone,\n    v_registration.photo_data,''active'',')=0 then
    raise exception 'approval school_people missing';
  end if;
  if strpos(d,E'  ) values (\n    v_registration.title,v_registration.full_name,v_registration.email,v_registration.phone,\n    v_registration.address,')=0 then
    raise exception 'approval profile title drift';
  end if;
  execute d;
end;
$m$;
