"""将本机样本投影到 Cloud 工作台协议。仅按当前权限返回数据。"""
import json
import time

from community_monitor import read, inspect_policy, policy_status, worker_state


def desk(cfg, service, ctx):
    now = time.time()
    stamp = int(now * 1000)
    caps = set(ctx['capabilities'])
    with read(cfg.state) as con:
        sample = con.execute('SELECT * FROM vc_samples ORDER BY at DESC LIMIT 1').fetchone()
        rows = []
        if 'metrics.read' in caps:
            # 每十分钟最后一个样本，最多保留 24 小时的有效采样。
            rows = con.execute("""SELECT at,cpu,mem,disk FROM vc_samples WHERE at IN
                (SELECT MAX(at) FROM vc_samples WHERE at>=? GROUP BY CAST(at/600000 AS INTEGER))
                ORDER BY at""", (stamp-86_400_000,)).fetchall()
        events = []
        if 'alerts.read' in caps:
            events = con.execute("""SELECT kind,last_seen,recovered,severity FROM vc_events
                WHERE last_seen>=? OR recovered IS NULL ORDER BY last_seen DESC LIMIT 10""",
                                 (now-86400,)).fetchall()
    age = (stamp - sample['at']) / 1000 if sample else None
    fresh = 'UNKNOWN' if not sample else ('FRESH' if 0 <= age <= max(cfg.interval*2,60) else 'STALE')
    state = sample['state'] if sample and fresh == 'FRESH' else fresh
    result = {'ok':True,'version':1,'server':stamp,'state':state, 'sample_at':sample['at'] if sample else None,
              'freshness':fresh,'age':age,'sample_interval':cfg.interval,
              'permissions':{'metrics':'metrics.read' in caps,'alerts':'alerts.read' in caps}}
    if 'services.read' in caps:
        worker = worker_state(cfg.state)
        counts = {'total':1,'healthy':int(worker=='active'),'unhealthy':int(worker=='inactive'),
                  'unknown':int(worker=='unknown')}
        result['overview'] = {'ts':now,'freshness':fresh,
            'sections':{'hosts':{'status':'ok'},'services':{'status':'ok','summary':counts}},
            'hosts':[{'id':'local','status':state,'freshness':fresh,'trusted':fresh=='FRESH','age_s':age}]}
    if 'metrics.read' in caps:
        result['nodes'] = {'local':{'state':fresh.lower(), 'at':sample['at'], 'cpu':sample['cpu'],
                                     'memory':sample['mem'],'disk':sample['disk']}} if sample else {}
        result['history54'] = {'local':[[r[0],*[None if v is None else round(v*10) for v in r[1:]]] for r in rows]}
    if 'alerts.read' in caps:
        result['rules'] = list(json.loads(sample['rules']).values()) if sample else []
        def kind(k):
            if 'policy' in k:
                return 'POLICY'
            if k.startswith('resource'):
                return 'RESOURCE'
            return 'BACKUP' if 'backup' in k else 'SERVICE UNHEALTHY'
        result['history'] = {'total':len(events),'items':[
            {'node':'local','last_seen':e['last_seen'],'state':'recovered' if e['recovered'] else 'active',
             'severity':e['severity'],'event_type':kind(e['kind'])} for e in events]}
    if 'maintenance.read' in caps:
        tasks = service.list_tasks(ctx, 10)
        mapping = {'QUEUED':'PENDING','PRECHECK':'RUNNING',
                   'VERIFYING':'RUNNING','ROLLING_BACK':'RUNNING'}
        kinds = {'secure_backup':'snapshot','backup_verify':'verify','policy_recovery':'apply_file'}
        result['tasks'] = {'scope':'local','tasks':[
            {'host_id':'local','kind':kinds.get(t['runbook_id'],'survey'), 'created_at':t['created_at'],
             'status':'REJECTED' if t['approval_status']=='REJECTED' else mapping.get(t['status'],t['status'])} for t in tasks]}
        result['finding'] = inspect_policy(cfg.home)
        result['policy'] = policy_status(cfg.home)
    return result
