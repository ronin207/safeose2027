"""Exercise real lifecycle Django store, migrations, HTTP views and admin page in a
Django test client. Temporary SQLite database, no external server or user data.
"""
import contextlib,io,json,tempfile
from pathlib import Path
from django.conf import settings

root=Path(tempfile.mkdtemp(prefix='safeose-codex-db-',dir='/private/tmp'))
settings.configure(SECRET_KEY='local-review-fixture-only',DEBUG=False,ALLOWED_HOSTS=['testserver'],
 ROOT_URLCONF=__name__,USE_TZ=True,
 INSTALLED_APPS=['django.contrib.auth','django.contrib.contenttypes','django.contrib.sessions','django.contrib.messages','django.contrib.admin','nlip_trail.iam_app','nlip_trail.lifecycle_app'],
 DATABASES={'default':{'ENGINE':'django.db.backends.sqlite3','NAME':root/'db.sqlite3','OPTIONS':{'transaction_mode':'IMMEDIATE'}}},
 MIDDLEWARE=['django.contrib.sessions.middleware.SessionMiddleware','django.contrib.auth.middleware.AuthenticationMiddleware','django.contrib.messages.middleware.MessageMiddleware'],
 TEMPLATES=[{'BACKEND':'django.template.backends.django.DjangoTemplates','APP_DIRS':True,'OPTIONS':{'context_processors':['django.template.context_processors.request','django.contrib.auth.context_processors.auth','django.contrib.messages.context_processors.messages']}}],
 NLIP_TRAIL_ORG='orga',NLIP_TRAIL_ANCHOR=root/'anchor.pem',NLIP_TRAIL_LOGIN_DIR=root)
import django
django.setup()
from django.contrib import admin
from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.db import IntegrityError,transaction
from django.test import Client
from django.urls import path
from nlip_trail.core import Key
from nlip_trail.lifecycle import enrol_request,credential_request
from nlip_trail.lifecycle_app import views
from nlip_trail.lifecycle_app.models import EnrolmentCode,KeyEvent,UsedRequest
from nlip_trail.iam_app.models import AgentKey
from nlip_trail.iam_admin import main as legacy_admin
urlpatterns=[path('admin/',admin.site.urls),path('nlip-trail-lifecycle/<str:op>',views.operation)]
(root/'anchor.pem').write_bytes(Key().to_pem())
call_command('migrate',verbosity=0)
results=[]
def record(name,actual,expect):results.append(dict(check=name,actual=actual,expected=expect,passed=actual==expect))
cycle=views.lifecycle();key=Key();who='review@orga';cred=cycle.enrol(enrol_request(key,who,cycle.issue_code(who)))
http=Client()
def snapshot():return {m.__name__:list(m.objects.order_by('pk').values()) for m in [AgentKey,EnrolmentCode,KeyEvent,UsedRequest]}
before=snapshot()
for name,k,identity,expected in [('valid',key,who,200),('unknown',Key(),who,403),('wrong-name',key,'other@orga',403)]:
 response=http.post('/nlip-trail-lifecycle/credential',json.dumps(credential_request(k,identity)),content_type='application/json')
 record('HTTP credential '+name,response.status_code,expected)
 record('HTTP credential '+name+' body',response.json().get('error') if expected==403 else response.json()['kid'],'no_credential' if expected==403 else key.kid)
record('HTTP credential questions leave database unchanged',snapshot()==before,True)
cycle.revoke(who)
response=http.post('/nlip-trail-lifecycle/credential',json.dumps(credential_request(key,who)),content_type='application/json')
record('HTTP revoked credential',response.json().get('error'),'credential_revoked')
row=AgentKey.objects.get(kid=key.kid)
try:
 with transaction.atomic():AgentKey.objects.filter(pk=row.pk).update(good=True)
 actual='accepted'
except IntegrityError:actual='IntegrityError'
record('direct ORM resurrection',actual,'IntegrityError')
try:
 with contextlib.redirect_stdout(io.StringIO()):legacy_admin(['enrol',who,key.pub,key.kid])
 actual='accepted'
except IntegrityError:actual='IntegrityError'
record('iam_admin enrol resurrection',actual,'IntegrityError')
user=get_user_model().objects.create_superuser(username='reviewer',password='test-only-local')
http.force_login(user)
url=f'/admin/agentkeys/agentkey/{row.pk}/change/'
page=http.get(url)
record('admin page GET',page.status_code,200)
record('admin excludes editable good field',b'name="good"' not in page.content,True)
posted=http.post(url,{'good':'on','identity':who,'kid':key.kid,'credential':json.dumps(cred),'_save':'Save'})
record('admin crafted good POST status',posted.status_code,302)
row.refresh_from_db();record('all three paths leave revoked key revoked',row.good,False)
# Exact expiry checks using the real database store as well as MemoryStore.
for idx,(delta,revoke) in enumerate([(-.001,None),(0,None),(0,'before'),(1,'after')]):
 now=[1800000000.0];cy=views.lifecycle();cy.clock=lambda:now[0];cy.cred_lifetime=10
 k=Key();identity=f'expiry{idx}@orga';c=cy.enrol(enrol_request(k,identity,cy.issue_code(identity),now=now[0]))
 if revoke=='before':cy.revoke(identity)
 now[0]=c['exp']+delta
 if revoke=='after':cy.revoke(identity)
 from nlip_trail.core import Refused
 try:cy.enrol(enrol_request(Key(),identity,cy.issue_code(identity),now=now[0]));actual='accepted'
 except Refused as e:actual=e.code
 record(f'database expiry {delta} {revoke}',actual,'recovery_required' if revoke else ('already_enrolled' if delta<0 else 'accepted'))
 if delta==0 and revoke is None:record('database expired reason',cy.store.key(k.kid)['reason'],'expired')
print(json.dumps({'checks':results,'database':str(root/'db.sqlite3')},indent=2))
raise SystemExit(0 if all(x['passed'] for x in results) else 1)
