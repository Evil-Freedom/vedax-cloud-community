"""Optional: exercise the installed Agent runtime against an in-process synthetic model."""
import json
import os
import secrets
from unittest.mock import patch

import community_monitor as mon
from community_config import configure
from mock_llm_server import MockLLMServer
from test_community import Fixture, SAMPLE
import vedax_agent


class LocalAgent(Fixture):
    def setUp(self):
        super().setUp()
        self.mock = MockLLMServer().start()
        self.addCleanup(self.mock.stop)
        provider = dict(url=self.mock.url, key=secrets.token_urlsafe(28), model='fixture',
                        stream=True, tools=True, json=True, priority=1)
        os.environ.update(VC_ENABLE_AI='1', VC_PROVIDERS=json.dumps({'fixture':provider}))
        self.cfg = configure(SAMPLE)

    def test_advisory_accept_and_reject(self):
        def choose(value):
            return {'choice':value, 'probabilities':{value:1}, 'confidence':0.92}
        answers = {'classify':choose('security_misconfiguration'), 'risk':{'score':2},
                   'evidence':{'noul':0.94}, 'remediation':choose('configuration_fix_candidate'),
                   'next_action':choose('prepare_remediation_plan')}
        policy = self.cfg.home/'monitor.json'
        policy.write_bytes(b'{"cpu":200}')
        self.mock.script.append({'content':json.dumps({'answers':answers})})
        ok = mon.advise(self.cfg.home)
        self.assertEqual(ok['decision_status'], 'OK')
        self.assertEqual(ok['risk_score'], 2)
        self.assertTrue(ok['advisory_only'])
        self.assertFalse(ok['authoritative'])
        answers['risk']['score'] = 9
        self.mock.script.append({'content':json.dumps({'answers':answers})})
        self.assertEqual(mon.advise(self.cfg.home)['decision_status'], 'INVALID_RESPONSE')
        self.assertEqual(len(self.mock.requests), 2)
        self.assertEqual(policy.read_bytes(), b'{"cpu":200}')
        self.assertFalse(self.svc.list_tasks(self.owner))

    def test_real_runtime_and_local_tool_call(self):
        rt = vedax_agent.AgentRuntime(state_db_path=self.cfg.state, service=self.svc)
        self.addCleanup(rt.close)
        limited = dict(self.owner, capabilities=[k for k in self.owner['capabilities'] if k != 'agent.knowledge.read'])
        with patch.object(rt.knowledge, 'search') as search:
            run = rt.start(limited, 'Check system health', background=False)
            search.assert_not_called()
        self.assertEqual(run['status'], 'COMPLETED', run.get('error_code'))
        self.assertGreaterEqual(len(self.mock.requests), 2)
        self.assertGreaterEqual(run['tool_calls'], 1)
        self.assertTrue(any(m.get('role')=='tool' for m in self.mock.requests[-1]['messages']))
        offered = [tool['function']['name'] for tool in self.mock.requests[0]['tools']]
        self.assertIn('get_system_health', offered)
        self.assertNotIn('create_backup', offered)
        self.assertNotIn('search_project_knowledge', offered)
        other = dict(self.owner, role='ADMIN', user_id=self.owner['user_id']+1)
        with self.assertRaises(vedax_agent.AgentError):
            rt.get_run(other, run['run_id'])
        self.assertFalse(self.svc.list_tasks(self.owner))

    def test_write_tool_requires_queue_and_approval(self):
        rt = vedax_agent.AgentRuntime(state_db_path=self.cfg.state, service=self.svc)
        self.addCleanup(rt.close)
        run = rt.start(self.owner, 'Request a local backup', background=False, mode='maintenance')
        self.assertEqual(run['status'], 'COMPLETED', run.get('error_code'))
        tasks = self.svc.list_tasks(self.owner)
        self.assertEqual(len(tasks), 1)
        self.assertEqual(tasks[0]['status'], 'AWAITING_APPROVAL')
        self.assertFalse((self.cfg.home/'backups').exists())
