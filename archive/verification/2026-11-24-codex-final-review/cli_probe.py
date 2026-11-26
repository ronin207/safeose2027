import contextlib,io,json,secrets
from pathlib import Path
from unittest.mock import patch
from nlip_trail import deploy,core,lifecycle
rid=next(v for _ in range(10000) if (v:=secrets.token_urlsafe(16)).startswith('-'))
rows=[]
for separator in [False,True]:
    err=io.StringIO()
    with patch.object(deploy,'cancel',return_value=0) as cancel,contextlib.redirect_stderr(err):
        try: code=deploy.main(['cancel','/unused']+(['--'] if separator else [])+[rid])
        except SystemExit as e: code=e.code
    rows.append({'separator':separator,'exit':code,'cancel_called':cancel.called,'stderr':err.getvalue()})
with patch.object(lifecycle.secrets,'token_urlsafe',side_effect=['-bad','--bad','_valid']):
    code=lifecycle.new_code()
print(json.dumps({'generated_request_id':rid,'cancel':rows,'new_code_filters_hyphen':code=='_valid'},indent=2))
