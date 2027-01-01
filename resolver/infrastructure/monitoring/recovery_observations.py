"""Stability observations from existing monitoring integrations. Never fabricates healthy."""
import json
import time


def resolver_adaptive_stability_sample(item):
	"""Collect a real monitoring sample for a due stability checkpoint. Never fabricates healthy."""
	stamp=time.time()
	item=item if isinstance(item,dict) else {}
	base={
		'status':'unknown',
		'sample_time':stamp,
		'source':'unavailable',
		'reason':'monitoring_integration_unavailable',
		'incident':item.get('incident'),
		'generation':item.get('generation'),
		'site':item.get('site'),
		'environment':item.get('environment') or 'default',
		'target_identity':item.get('target_identity') or item.get('device'),
		'enrollment_digest':item.get('enrollment_digest'),
		'action_id':item.get('action_id'),
		'dispatch_id':item.get('dispatch_id') or item.get('action_id'),
		'recovery_episode':str(item.get('incident'))+':'+str(item.get('generation')),
		'enrollment_identity':item.get('action_id'),
		'freshness':'UNKNOWN',
		'health_classification':'UNKNOWN',
		'verification_reason':'monitoring_integration_unavailable',
	}
	try:
		case=resolver_case(item.get('incident'))
	except Exception:
		case=None
	if not case:
		base['reason']='incident_unavailable'
		base['verification_reason']='incident_unavailable'
		return base
	try:
		labels=json.loads(case.get('event') or '{}').get('labels') or {}
	except (TypeError,ValueError):
		labels={}
	action=str(item.get('action_id') or '')
	try:
		if action.startswith('linux_') or action.startswith('technitium_'):
			target=resolver_service_target(labels) if 'resolver_service_target' in globals() else None
			if not target:
				base['reason']='service_enrollment_missing'
				base['verification_reason']='service_enrollment_missing'
				return base
			observation=service_recovery_observe(target,device_rpc,dns_probe if target.get('kind')=='technitium' else None)
			status=observation.get('status')
			sample_time=stamp
			if target.get('kind')=='ubuntu':
				app=resolver_service_application(target,case.get('attempt_at') or case.get('started') or stamp)
				sample_time=app.get('sample_time') if isinstance(app,dict) and app.get('sample_time') is not None else stamp
				if observation.get('status')=='process_active' and isinstance(app,dict) and app.get('status')=='healthy':
					status='healthy'
				elif observation.get('status') in ('stopped','failed') or (isinstance(app,dict) and app.get('status')=='unhealthy'):
					status='unhealthy'
				else:
					status='unknown'
			elif status=='healthy' and observation.get('independent_health') is True:
				status='healthy'
			elif status in ('stopped','process_active'):
				status='unhealthy' if observation.get('dns_health')=='unhealthy' or observation.get('status')=='stopped' else 'unknown'
			else:
				status='unknown'
			return {**base,'status':status if status in ('healthy','unhealthy','unknown') else 'unknown','sample_time':sample_time,'source':'service_recovery_observe','reason':None if status in ('healthy','unhealthy') else 'independent_health_unproven','health_classification':status,'verification_reason':observation.get('dns_health') or observation.get('process_status') or status,'freshness':'FRESH'}
		if action in ('docker_container_start','alloy_start'):
			service='alloy' if action=='alloy_start' else (resolver_docker_target(labels) or {}).get('service') or item.get('device')
			state=device_rpc({'_ui':'docker_service_status','service':service})
			if not isinstance(state,dict):
				base['reason']='container_state_unavailable'
				return base
			probe={'status':'unknown'}
			target=resolver_docker_target(labels) if action!='alloy_start' else None
			if target and target.get('probe') and 'application_health' in globals():
				probe=application_health(target['probe'],case.get('attempt_at') or case.get('started') or stamp)
			running=state.get('running') is True or state.get('status')=='running'
			health=state.get('health') or state.get('Health')
			if action=='alloy_start':
				alloy_probe={'status':'unknown'}
				if 'application_health' in globals():
					try:
						alloy_probe=application_health('alloy',case.get('attempt_at') or stamp)
					except Exception:
						alloy_probe={'status':'unknown','reason':'alloy_probe_failed'}
				if running and isinstance(alloy_probe,dict) and alloy_probe.get('status')=='healthy':
					status='healthy'
					probe=alloy_probe
				elif state.get('status') in ('exited','dead') or state.get('running') is False or (isinstance(alloy_probe,dict) and alloy_probe.get('status')=='unhealthy'):
					status='unhealthy'
				else:
					return {**base,'status':'unknown','source':'docker_service_status','reason':'alloy_independent_verification_unavailable','sample_time':stamp}
			elif running and probe.get('status')=='healthy':
				status='healthy'
			elif state.get('status') in ('exited','dead') or state.get('running') is False or probe.get('status')=='unhealthy':
				status='unhealthy'
			else:
				status='unknown'
			sample_time=probe.get('sample_time') if isinstance(probe,dict) and probe.get('sample_time') is not None else stamp
			return {**base,'status':status,'sample_time':sample_time,'source':'docker_service_status','reason':None if status in ('healthy','unhealthy') else 'container_health_unproven','health_classification':status,'verification_reason':str(probe.get('status') or state.get('status') or 'unknown'),'freshness':'FRESH'}
	except Exception as exc:
		base['reason']='monitoring_error:'+type(exc).__name__
		base['verification_reason']=base['reason']
		return base
	base['reason']='unsupported_recovery_kind'
	base['verification_reason']='unsupported_recovery_kind'
	return base

