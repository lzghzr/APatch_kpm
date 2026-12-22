#!/usr/bin/env python3
"""用包内脚本和 WebUI 核对驱动来源、连接显示及手动规则转储。"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import zipfile

import test_nomount_dev111_dom as regression


def check_probe(package, work):
    with zipfile.ZipFile(package) as archive:
        script = archive.read('webroot/index.js')
        common = archive.read('common.sh').decode()
    # 只重定位内核只读文件，运行包内实际的控制流和版本判据。
    kernel = work / 'kernel'
    kernel.mkdir()
    common = common.replace('/proc/modules', str(kernel / 'modules'))
    common = common.replace('/sys/module', str(kernel / 'sys'))
    sys_module = kernel / 'sys/nomount'
    module_dir = work / 'modules/nomount'
    (module_dir / 'bin').mkdir(parents=True)
    (module_dir / 'common.sh').write_text(common)
    (module_dir / 'module.prop').write_text('version=v2.3.1-test\n')
    nm = module_dir / 'bin/nm'
    nm.write_text('''#!/bin/sh
printf '%s\\n' "$*" >> "$CALLS"
case "$*" in
    version) [ -n "$VERSION" ] && printf '%s\\n' "$VERSION" ;;
    'uid block_isolated') printf '%s\\n' "$ISOLATED" ;;
    'rule list')
        if [ "$RULE_ERROR" -ne 0 ]; then
            printf '%s\\n' 'fixture: rule list failed' >&2
            exit "$RULE_ERROR"
        fi
        printf '%s\\n' "$RULES" ;;
    *) exit 93 ;;
esac
''')
    nm.chmod(0o755)
    query = subprocess.check_output(['node', '-e', r'''
const source = require('node:fs').readFileSync(0, 'utf8');
const MOD_DIR = process.argv[1];
const home = source.slice(source.indexOf('async function loadHome('));
const template = home.slice(home.indexOf('const script = ') + 'const script = '.length);
process.stdout.write(eval(template.slice(0, template.indexOf('`;', 1) + 1)));
''', str(module_dir.parent)], input=script).decode()
    live = 'nomount 4096 0 - Live 0x0\n'
    other = 'nomount_helper 4096 0 - Live 0x0\n'
    version = '23 (786)'
    kpm = '23 (KPM 2.3.0-20261114)'
    rows = [
        ('kpm', kpm, live, version, True, '0', 'api', 'kpm'),
        ('kpm-v22', '22 (KPM old)', None, None, False, '1', 'api', 'kpm'),
        ('lkm', version, other + live, version, True, '1', 'api', 'lkm'),
        ('no-node-live', version, other + live, None, False, '1', 'api', 'lkm'),
        ('no-node-bare', '23', live, None, False, '0', 'api', 'lkm'),
        ('no-node-kpm', kpm, live, None, False, '0', 'api', 'kpm'),
        ('no-node-duplicate', version, live + live, None, False, '0', 'api', 'unknown'),
        ('no-node-short', version, 'nomount 4096 0 - Live', None, False, '0', 'api', 'unknown'),
        ('no-node-invalid', version, 'nomount bad 0 - Live 0x0', None, False, '0', 'api', 'unknown'),
        ('no-node-loading', version, live.replace('Live', 'Loading'), None, False, '0', 'api', 'unknown'),
        ('no-node-empty', version, '', None, False, '0', 'api', 'unknown'),
        ('no-node-other', version, other, None, False, '0', 'api', 'unknown'),
        ('no-node-no-proc', version, None, None, False, '0', 'api', 'unknown'),
        ('no-node-no-sysfs', version, live, None, False, '0', 'api', 'unknown'),
        ('kpm-v24', '24 (KPM 2.4.0-20261221)', live, version, True, '0', 'api', 'kpm'),
        ('no-node-unsupported', '25', live, None, False, '0', 'incompatible', ''),
        ('no-node-incomplete', version, live, None, False, '', 'incompatible', ''),
        ('lkm-without-unload', '22', 'nomount 4096 - - Live 0x0\n', '22', True, '0', 'api', 'lkm'),
        ('built-in', version, other, version, False, '0', 'api', 'built-in'),
        ('built-in-empty-modules', version, '', version, False, '0', 'api', 'built-in'),
        ('proc-unreadable', version, None, version, False, '0', 'api', 'unknown'),
        ('sysfs-unreadable', version, live, None, False, '0', 'api', 'unknown'),
        ('sysfs-disagrees', version, live, '23 (787)', True, '0', 'api', 'unknown'),
        ('similar-name', version, other, None, False, '0', 'api', 'unknown'),
        ('not-live', version, live.replace('Live', 'Loading'), version, True, '0', 'api', 'unknown'),
        ('malformed-row', version, 'nomount 4096\n', version, False, '0', 'api', 'unknown'),
        ('dynamic-sysfs-without-proc-entry', version, '', version, True, '0', 'api', 'unknown'),
        ('wrong-kpm-marker', '23 (Not KPM example)', '', None, False, '0', 'api', 'unknown'),
        ('api-not-found', '', live, version, True, '0', 'incompatible', ''),
        ('unsupported', '25 (KPM future)', live, version, True, '0', 'incompatible', ''),
        ('isolated-query-invalid', kpm, live, version, True, '', 'incompatible', ''),
    ]
    calls = work / 'calls'
    for name, reported, modules, sys_version, init, isolated, api, driver in rows:
        sys_module.mkdir(parents=True, exist_ok=True)
        for file, data in [('modules', modules), ('version', sys_version), ('initstate', 'live' if init else None)]:
            path = (kernel if file == 'modules' else sys_module) / file
            if data is None:
                path.unlink(missing_ok=True)
            else:
                path.write_text(data + '\n')
        if name.startswith('no-node-'):
            sys_module.rmdir()
        if name == 'no-node-no-sysfs':
            sys_module.parent.rmdir()
        calls.write_text('')
        result = subprocess.run(['/bin/sh', '-c', 'getprop() { echo fixture; }\n' + query],
                                env=dict(os.environ, CALLS=str(calls), VERSION=reported, ISOLATED=isolated),
                                text=True, capture_output=True, check=True)
        parts = [part.strip() for part in result.stdout.split('|||')]
        expected = [reported, api, driver] if driver else [reported, api]
        assert parts[5:] == expected, (name, parts, result.stderr)
        assert calls.read_text().splitlines() == (['version', 'uid block_isolated']
                                                     if reported.startswith(('22', '23', '24')) else ['version']), name
    print(f'PASS {len(rows)} packaged Home query cases, one version read each')
    selected = ['kpm', 'lkm', 'built-in', 'sysfs-disagrees', 'unsupported', 'no-node-live']
    states = {name: {'version': reported, 'api': api, 'driver': driver}
              for name, reported, _, _, _, _, api, driver in rows}
    return [states[name] for name in selected]


def check_dump(package, work):
    with zipfile.ZipFile(package) as archive:
        script = archive.read('webroot/index.js')
    query = subprocess.check_output(['node', '-e', r'''
const source = require('node:fs').readFileSync(0, 'utf8');
const MOD_DIR = process.argv[1];
const handler = source.slice(source.indexOf('btnDumpNow.onclick ='));
const command = handler.match(/await exec\((`[^`]+`)\)/)[1];
process.stdout.write(eval(command));
''', str(work / 'modules')], input=script).decode()
    tools = work / 'tools'
    tools.mkdir()
    log = tools / 'log'
    log.write_text('''#!/bin/sh
printf '%s\\t%s\\t%s\\t%s\\t%s\\n' "$@" >> "$DUMP_LOG"
[ "$5" != "$FAIL_LOG_LINE" ]
''')
    log.chmod(0o755)
    calls, entries = work / 'calls', work / 'log-entries'
    begin, end = 'rules dump started (webui)', 'rules dump end'
    first, second = '/system/first -> /source/has space', r'/system/second -> /source/has\slash'
    rules = '\n'.join((first, '', second))
    rows = [
        ('rules', rules, 0, '', 0, [begin, first, second, end]),
        ('empty', '', 0, '', 0, [begin, end]),
        ('query error', rules, 7, '', 7, []),
        ('start log error', rules, 0, begin, 1, [begin]),
        ('rule log error', rules, 0, first, 1, [begin, first]),
        ('end log error', rules, 0, end, 1, [begin, first, second, end]),
    ]
    for name, listing, query_rc, fail_log, expected, messages in rows:
        calls.write_text('')
        entries.write_text('')
        result = subprocess.run(['/bin/sh', '-c', query],
                                env=dict(os.environ, PATH=str(tools) + os.pathsep + os.environ['PATH'],
                                         CALLS=str(calls), VERSION='24 (KPM fixture)', ISOLATED='0',
                                         RULES=listing, RULE_ERROR=str(query_rc),
                                         DUMP_LOG=str(entries), FAIL_LOG_LINE=fail_log),
                                text=True, capture_output=True)
        assert result.returncode == expected, (name, result.stderr)
        assert calls.read_text() == 'version\nuid block_isolated\nrule list\n', name
        assert entries.read_text().splitlines() == ['-t\tnomount\t-p\ti\t' + m for m in messages], name
        if query_rc:
            assert 'fixture: rule list failed' in result.stderr, name
    calls.write_text('')
    entries.write_text('')
    incompat = subprocess.run(['/bin/sh', '-c', query],
                              env=dict(os.environ, PATH=str(tools) + os.pathsep + os.environ['PATH'],
                                       CALLS=str(calls), VERSION='25', ISOLATED='0',
                                       RULES=rules, RULE_ERROR='0',
                                       DUMP_LOG=str(entries), FAIL_LOG_LINE=''),
                              text=True, capture_output=True)
    assert incompat.returncode != 0
    assert calls.read_text() == 'version\n'
    assert entries.read_text() == ''
    print(f'PASS {len(rows) + 1} packaged manual dump shell cases')


def check_render(package, browser, output, states):
    oracle = regression.oracle
    before = '${fixture.driverVersion}|||${fixture.apiMode}'
    assert oracle.FIXTURE.count(before) == 1
    oracle.FIXTURE = oracle.FIXTURE.replace(before, before + '|||${fixture.driverType || ""}')
    before = 'calls: [],'
    assert oracle.FIXTURE.count(before) == 1
    oracle.FIXTURE = oracle.FIXTURE.replace(before, before + ' dumpEnabled: false, dumpError: 0,')
    before = """else if(cmd.includes('<<<NMSTATE>>>')) stdout=[JSON.stringify(fixture.blocked),'no','no','0',JSON.stringify(fixture.saved)]"""
    assert oracle.FIXTURE.count(before) == 1
    oracle.FIXTURE = oracle.FIXTURE.replace(before, '''else if(cmd.endsWith('/nomount/dump_rules') && /^(touch|rm) /.test(cmd)) fixture.dumpEnabled=cmd.startsWith('touch ');
  else if(cmd.includes('nm_dump_rules webui')) errno=fixture.dumpError;
  else if(cmd.includes('<<<NMSTATE>>>')) stdout=[JSON.stringify(fixture.blocked),'no',fixture.dumpEnabled?'yes':'no','0',JSON.stringify(fixture.saved)]''')
    extra = r'''
  switchToTab('view-home',false);
  document.querySelector('.root_layout').style.maxWidth='320px';
  const types=DRIVER_STATES;
  const showDriver=async(state,label)=>{
   fixture.driverVersion=state.version;fixture.apiMode=state.api;fixture.driverType=state.driver;
   await loadHome();
   await waitFor(()=>getHomeElements().statusLabel.textContent.includes(state.version)&&
    getHomeElements().driverType.textContent===label&&
    getHomeElements().statusCard.classList.contains(state.api==='api'?'active':'inactive'));
   check(getHomeElements().modeBadge.textContent===translate(state.api==='api'?'mode_connected':'mode_incompatible'),'connection badge preserved');
   const card=getHomeElements().statusCard.getBoundingClientRect();
   for(const node of [getHomeElements().modeBadge,getHomeElements().driverType]) {
    if(!node.textContent) continue;
    const badge=node.getBoundingClientRect();
    check(badge.width>0&&badge.left>=card.left&&badge.right<=card.right,'badge fits narrow status card');
   }
  };
  await setAppLocale('en',false);
  await showDriver(types[5],'LKM');
  await showDriver(types[2],'Built-in');
  await showDriver(types[3],'Type unknown');
  await setAppLocale('zh',false);
  for(const [i,label] of ['KPM','LKM','内建','类型未知',''].entries()) await showDriver(types[i],label);
  await showDriver(types[0],'KPM');
  const cache=JSON.parse(localStorage.getItem('nm_home_cache'));
  check(!('driverType' in cache),'kernel type not persisted');
  fixture.driverVersion=types[1].version;fixture.apiMode='api';fixture.driverType=types[1].driver;
  const refreshed=loadHome();
  check(getHomeElements().driverType.textContent==='','cached repaint does not claim stale KPM');
  await refreshed;
  await waitFor(()=>getHomeElements().driverType.textContent==='LKM');
  await showDriver(types[0],'KPM');
  for(const action of ['load','unload']) {
   const run=action==='load'?loadModule:unloadModule;
   const warning='nm: skipping symlink loop: "/example/nm_'+action+'_status=1"\n';
   fixture.moduleFailure={errno:0,stderr:warning+'nm_'+action+'_status=0\n'};
   await run('example');
   check(true,'successful final status wins over warning path');
   fixture.moduleFailure={errno:0,stderr:warning};
   let failed=false;try{await run('example')}catch(e){failed=true}
   check(failed,'warning is not an operation status');
  }
  fixture.moduleFailure=null;
  switchToTab('view-options',false);
  await loadOptions();
  const trigger=document.getElementById('btn-dump-now');
  const toggleDump=document.querySelector('#setting-dumprule input');
  check(!trigger.classList.contains('is-visible')&&trigger.getAttribute('aria-hidden')==='true','manual dump hidden when disabled');
  toggleDump.click();
  await waitFor(()=>fixture.dumpEnabled&&trigger.getBoundingClientRect().width>0);
  check(trigger.textContent==='立即转储规则','manual dump action visible in Chinese');
  const expectedDump=`sh -c 'MODDIR=${MOD_DIR}/nomount; . "$MODDIR/common.sh" && nm_check_api >/dev/null 2>&1 && nm_dump_rules webui'`;
  for(const code of [0,7,1]) {
   fixture.dumpError=code;
   const firstCall=fixture.calls.length, firstToast=fixture.toasts.length;
   trigger.click();
   check(trigger.disabled,'manual dump waits for shell result');
   await waitFor(()=>!trigger.disabled&&fixture.toasts.length===firstToast+1);
   check(fixture.calls.slice(firstCall).join('\n')===expectedDump,'manual dump invokes only the packaged helper');
   check(fixture.toasts.at(-1)===translate(code===0?'dump_done':'dump_failed'),'manual dump reports shell status');
  }
  await loadOptions();
  check(toggleDump.checked&&trigger.classList.contains('is-visible')&&trigger.getAttribute('aria-hidden')==='false','manual dump leaves startup setting enabled');
  trigger.scrollIntoView({block:'center'});
'''.replace('DRIVER_STATES', json.dumps(states))
    marker = "  report.textContent='PASS '+checks"
    assert oracle.TEST.count(marker) == 1
    oracle.TEST = oracle.TEST.replace(marker, extra + '\n' + marker, 1)
    sys.argv = [sys.argv[0], '--zip', str(package), '--browser', str(browser), '--output', str(output)]
    oracle.main()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--zip', type=Path, required=True)
    parser.add_argument('--browser', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    states = check_probe(args.zip, out)
    check_dump(args.zip, out)
    check_render(args.zip, args.browser, out / 'browser', states)


if __name__ == '__main__':
    main()
