"""Run the reviewed-grant UAT using the existing Docker Desktop HTTP fixture."""
import base64
import os
import re
import secrets
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path

def docker(*args):
    return sp.check_output(['docker','--context','desktop-linux',*args],stderr=sp.STDOUT).decode(errors='replace').strip()

if len(sys.argv) not in (4,5,6) or (len(sys.argv)==6 and sys.argv[4]!='--pending-only'):
    raise SystemExit("usage: run-reviewed-grant-http.py PANEL_REPO PANEL_TAR ARTIFACTS [OLD_UK_BINARY | --pending-only [OLD_US_BINARY]]")
panel,snapshot,artifacts=[Path(x).resolve(strict=True) for x in sys.argv[1:4]]
pending_only=len(sys.argv)>4 and sys.argv[4]=='--pending-only'
previous=Path(sys.argv[-1]).resolve(strict=True) if len(sys.argv)==6 or (len(sys.argv)==5 and not pending_only) else None
test_name=('TestReviewedPendingOnlyRealLaravel' if pending_only else
           'TestReviewedUKBatchRealLaravel' if previous else 'TestReviewedGrantRecoveryRealLaravel')
node=Path(__file__).resolve().parent.parent
if os.getenv('DOCKER_HOST') or os.getenv('DOCKER_CONTEXT') or not docker(
    'context','inspect','desktop-linux','-f','{{.Endpoints.docker.Host}}').startswith('npipe://'):
    raise SystemExit('Local Docker Desktop is required')
wf=(panel/'.github/workflows/snell-m53-http-dev2.yml').read_text()
env=dict(re.findall(r"^      ([A-Z0-9_]+): '?([^'\n]+)'?$",wf,re.M))
env={k:v for k,v in env.items() if k.startswith(('DB_','XSE_','REDIS_','APP_','CACHE_','QUEUE_','INSTALLED'))}
stage=wf.split("- name: M6 actual native admin creation and independent Snell executable",1)[1].split('        run:',1)[0]
env.update(dict(re.findall(r"^          ([A-Z0-9_]+): '?([^'\n]+)'?$",stage,re.M)))
pw=secrets.token_hex(24)
env.update(APP_KEY='base64:'+base64.b64encode(secrets.token_bytes(32)).decode(),DB_PASSWORD=pw,
           APP_URL='http://127.0.0.1:18088',XSE_REVIEWED_RECOVERY_CI='1',RUNNER_TEMP='/tmp/lab',
           XSE_HTTP_FIXTURE='/tmp/lab/product.json',XSE_M6_TEST_BINARY='/tmp/lab/node',
           XSE_REVIEWED_RECOVERY_DB_HELPER='/reviewed-db.php')
if pending_only:
    env['XSE_NATIVE_SHADOWTLS_LAB']='true'
if (env['DB_HOST'],env['DB_DATABASE'],env['DB_USERNAME'],env['APP_ENV'])!=('127.0.0.1','xse_http_ci','xse_ci','testing'):
    raise SystemExit('Fixture environment is not isolated')
fixture=(panel/'panel/tests/native_http_fixture.php').read_text(encoding='utf8')
fixture=fixture.replace("getenv('GITHUB_ACTIONS')!=='true'","getenv('XSE_REVIEWED_RECOVERY_CI')!=='1'||getenv('RUNNER_TEMP')!=='/tmp/lab'").replace(r'10\.7\.3',r'11\.4\.14').replace('Expected MariaDB 10.7.3','Expected MariaDB 11.4.14')
fixture=fixture.replace("getenv('DB_PASSWORD')!=='ci-http-not-production'",
                        "!preg_match('/^[a-f0-9]{48}$/D',(string)getenv('DB_PASSWORD'))")
fixture=fixture.replace("'ci-http-not-production'","getenv('DB_PASSWORD')")

with tempfile.TemporaryDirectory(prefix='reviewed-uat-') as tmp:
    tmp=Path(tmp)
    (tmp/'fixture.php').write_text(fixture,encoding='utf8')
    (tmp/'env').write_text(''.join(f'{k}={v}\n' for k,v in env.items()))
    db=app=None
    try:
        db=docker('run','--rm','-d','--network','none','--memory=420m','--tmpfs','/var/lib/mysql:rw,size=256m',
                  '-e','MARIADB_RANDOM_ROOT_PASSWORD=1','-e','MARIADB_DATABASE=xse_http_ci',
                  '-e','MARIADB_USER=xse_ci','-e','MARIADB_PASSWORD='+pw,'mariadb:11.4','--innodb-buffer-pool-size=32M')
        if docker('inspect','-f','{{.HostConfig.NetworkMode}}',db)!='none':
            raise RuntimeError('MariaDB network isolation is required')
        app=docker('run','--rm','-d','--network','container:'+db,'--memory=1100m','--env-file',str(tmp/'env'),
                   '-v',str(snapshot)+':/tmp/panel.tar:ro','-v',str(artifacts)+':/artifacts:ro',
                   '-v',str(tmp/'fixture.php')+':/fixture.php:ro',
                   '-v',str(node/'cmd/xboard-node-snell/testdata/reviewed-grant-http.php')+':/reviewed-db.php:ro',
                   '-v',str(panel/'panel/files/app/SnellExtension')+':/extension:ro',
                   '-v',str(panel/'panel/files/database/migrations')+':/extension-migrations:ro',
                   '-w','/upstream-panel','local/xse-panel:ha','sleep','900')
        def sh(code):
            return docker('exec',app,'sh','-ec',code)
        for _ in range(50):
            if sp.run(['docker','--context','desktop-linux','exec',db,'healthcheck.sh','--connect','--innodb_initialized'],capture_output=True).returncode==0:
                break
            time.sleep(1)
        else:
            raise RuntimeError('isolated MariaDB readiness')
        sh('tar xf /tmp/panel.tar; test ! -e .env; cp -r /extension/. app/SnellExtension/; '
           'cp /extension-migrations/*.php database/migrations/; mkdir -m700 /tmp/lab; '
           'cp /artifacts/xboard-node-snell /tmp/lab/node; cp /artifacts/machine.test /tmp/lab/machine.test; '
           'chmod 755 /tmp/lab/node /tmp/lab/machine.test; '
           'redis-server --bind 127.0.0.1 --daemonize yes; php /fixture.php preflight')
        if previous:
            docker('cp',str(previous),app+':/tmp/lab/previous')
            sh('chmod 755 /tmp/lab/previous')
        print(sh('php artisan migrate --force >/tmp/migrations.log; '
           'export XSE_CI_REDIS_EXPECTED=$(redis-cli info server | sed -n "s/^redis_version://p" | tr -d "\\r"); '
           'XSE_BILLING_MODE=strict XSE_NATIVE_PERIOD_FENCE=true XSE_NATIVE_TIME_RATE=false XSE_NATIVE_DEVICES=false XSE_NATIVE_TRAFFIC_FILTERS=false php /fixture.php seed /upstream-panel /tmp/lab/seed.json; '
           'php /fixture.php seed-product /upstream-panel /tmp/lab/product.json; test -s /tmp/lab/seed.json; test -s /tmp/lab/product.json'))
        docker('exec','-d',app,'sh','-ec','export PHP_CLI_SERVER_WORKERS=4; exec php -d opcache.enable_cli=0 '
               '-S 127.0.0.1:18088 -t public public/index.php >/tmp/http.log 2>&1')
        for _ in range(25):
            if sp.run(['docker','--context','desktop-linux','exec',app,'php','-r','$c=@fsockopen("127.0.0.1",18088); exit($c?0:1);'],capture_output=True).returncode==0:
                break
            time.sleep(1)
        else:
            raise RuntimeError('isolated Laravel HTTP readiness')
        print('isolated Laravel HTTP and MariaDB ready',flush=True)
        previous_env="XSE_M6_UK_PREVIOUS=/tmp/lab/previous " if previous else ""
        output=sh(f"{previous_env}/tmp/lab/machine.test -test.v -test.timeout=135s -test.run '^{test_name}$'")
        print(output)
        if not re.search(rf"^--- PASS: {test_name} \(",output,re.M):
            raise RuntimeError('Real Laravel recovery test did not pass')
    except sp.CalledProcessError as exc:
        print((exc.output or b'').decode(errors='replace')[-3500:],file=sys.stderr)
        raise SystemExit(exc.returncode) from None
    finally:
        for cid in (app,db):
            if cid:
                sp.run(['docker','--context','desktop-linux','stop','-t','5',cid],capture_output=True)
