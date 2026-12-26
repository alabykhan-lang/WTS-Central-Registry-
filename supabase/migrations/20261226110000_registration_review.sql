-- Keep newer unrelated scope and allocation logic intact. Fail closed on drift.
do $m$
declare d text;
begin
 d:=pg_get_functiondef('wts_internal.school_staff_registration_password_finalize()'::regprocedure);
 if strpos(d,$q$new.registration_status in ('rejected','withdrawn')$q$)=0 then raise exception 'finalize drift'; end if;
 execute replace(d,$q$new.registration_status in ('rejected','withdrawn')$q$,$q$new.registration_status='withdrawn'$q$);
 d:=pg_get_functiondef('public.school_registry_read_v2_unrestricted(uuid,text,text,jsonb)'::regprocedure);
 if strpos(d,$q$if v_action='registrations' then$q$)=0 or strpos(d,'end designation,s.department')=0 then raise exception 'read drift'; end if;
 d:=replace(d,$q$if v_action='registrations' then$q$,$q$if v_action='registrations' then
 if not coalesce(wts_internal.school_registry_has_capability(v_ent,'portfolio.manage'),false) then return jsonb_build_object('ok',false,'code','REGISTRY_CAPABILITY_DENIED'); end if;$q$);
 execute replace(d,'end designation,s.department',$q$end designation,s.metadata->>'duties' as duties,s.department$q$);
 d:=pg_get_functiondef('public.school_registry_write_v2(uuid,text,text,jsonb)'::regprocedure);
 if strpos(d,'select outcome into v_existing')=0 or strpos(d,$q$if v_action='registration.under_review' then$q$)=0 then raise exception 'write drift'; end if;
 d:=replace(d,'select outcome into v_existing',$q$if v_action like 'registration.%' then
 if not coalesce(wts_internal.school_registry_has_capability(v_ent,'portfolio.manage'),false) then return jsonb_build_object('ok',false,'code','REGISTRY_CAPABILITY_DENIED'); end if;
 perform pg_advisory_xact_lock(hashtext(v_request_id::text)); end if;
 select outcome into v_existing$q$);
 execute overlay(d placing $q$if v_action in ('registration.under_review','registration.reconsider') then
 begin v_student:=(p_payload->>'registrationId')::uuid; exception when others then return jsonb_build_object('ok',false,'code','REGISTRATION_ID_INVALID'); end;
 v_status:=case when v_action='registration.reconsider' then 'pending' else 'under_review' end;
 update public.school_staff_registrations set registration_status=v_status,rejection_reason=null,reviewed_by_person_id=v_actor,reviewed_at=now(),updated_at=now()
 where id=v_student and initial_password_hash is not null and registration_status=case when v_status='pending' then 'rejected' else 'pending' end;
 if not found then return jsonb_build_object('ok',false,'code','REGISTRATION_NOT_REVIEWABLE'); end if;
 insert into public.school_registry_audit(actor_type,actor_id,action,entity_type,entity_id,request_id)
 values('person',v_actor::text,case when v_status='pending' then 'staff.registration_reconsidered' else 'staff.registration_under_review' end,'school_staff_registration',v_student::text,v_request_id);
 v_result:=jsonb_build_object('ok',true,'code',case when v_status='pending' then 'REGISTRATION_RECONSIDERED' else 'REGISTRATION_UNDER_REVIEW' end,'request_id',v_request_id);
 insert into public.school_registry_request_outcomes values(v_request_id,v_actor,v_action,v_result,now()); return v_result;
 end if;
 $q$ from strpos(d,$q$if v_action='registration.under_review' then$q$) for strpos(d,$q$if v_action in ('registration.approve','registration.reject')$q$)-strpos(d,$q$if v_action='registration.under_review' then$q$));
 d:=pg_get_functiondef('wts_internal.school_registry_approve_registration_v2(uuid,uuid,jsonb)'::regprocedure);
 if strpos(d,'if v_category not in')=0 or strpos(d,$q$'emergency_contact',v_registration.emergency_contact$q$)=0 or strpos(d,$q$'position_assigned',v_designation$q$)=0 or strpos(d,'for update;')=0 or strpos(d,'insert into public.school_registry_audit(')=0 then raise exception 'approval drift'; end if;
 d:=replace(d,'if v_category not in',$q$if v_registration.initial_password_hash is null or v_department is null or v_school_section is null or nullif(trim(p_payload->>'staffCategory'),'') is null or coalesce(length(trim(p_payload->>'duties')),0) not between 1 and 500 then return jsonb_build_object('ok',false,'code','REGISTRATION_DETAILS_REQUIRED'); end if;
 if lower(v_designation) ~ '(super[[:space:]_-]*admin|developer|system[[:space:]_-]*owner)' then return jsonb_build_object('ok',false,'code','STAFF_DESIGNATION_TECHNICAL_PRIVILEGE_FORBIDDEN'); end if;
 if v_category not in$q$);
 d:=replace(d,$q$'emergency_contact',v_registration.emergency_contact$q$,$q$'duties',trim(p_payload->>'duties'),'emergency_contact',v_registration.emergency_contact$q$);
 d:=replace(d,$q$'position_assigned',v_designation$q$,$q$'duties',trim(p_payload->>'duties'),'staff_category',v_category,'position_assigned',v_designation$q$);
 execute replace(d,'insert into public.school_registry_audit(',$q$if not exists(select 1 from public.school_identity_credentials where person_id=v_person_id and credential_status='active' and password_hash=v_registration.initial_password_hash) then raise exception 'credential activation failed'; end if;
 with linked as (insert into public.user_profiles(email,full_name,role) values(v_registration.email,v_registration.full_name,'teacher') returning id) update public.staff_attendance_profiles set user_profile_id=linked.id from linked where staff_attendance_profiles.id=v_staff_id;
 insert into public.school_registry_audit($q$);
end;
$m$;
revoke execute on function public.school_staff_registration_management_session_api(uuid,text,text,jsonb) from public,anon,authenticated;
