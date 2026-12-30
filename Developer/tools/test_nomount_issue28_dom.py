#!/usr/bin/env python3
"""Check fresh ZIP page ownership and Home counts with a mock CLI; run once per root spelling."""
import sys

import test_nomount_dev111_dom as regression


FIXTURE = r"""
fixture.full = '/data/adb/modules/';
fixture.short = '/adb/modules/';
fixture.id = 'kp_enhancer';
fixture.mod = (modId, extra={}) => ({
  modId, realName:modId, disable:false, skipMount:false, hasInjectable:true,
  root:fixture.full+modId, links:[], ...extra
});
fixture.rule = (real, virtual='/system/etc/demo') => ({virtual, real});
fixture.moduleData = {
  mods:[fixture.mod(fixture.id), fixture.mod(fixture.id+'_extra'), fixture.mod('kp'),
        fixture.mod('empty',{hasInjectable:false})],
  rules:[fixture.rule(fixture.initialRoot+fixture.id+'/system/etc/demo')]
};
"""

TEST = r"""
setTimeout(async () => {
  const report = document.createElement('pre');
  report.id='dev099-result';
  document.body.prepend(report);
  let checks=0;
  const check=(ok,msg)=>{if(!ok)throw new Error(msg);checks++;};
  try {
    const {id,full,short,rule,mod,moduleData:data}=fixture;
    const original=data.rules;
    const count=n=>n===1 ? translate('module_injected_count') : translate('modules_injected_count',{count:n});
    const owner=name=>moduleInfoCache.find(m=>m.modId===name);
    const card=name=>document.querySelector('#modules-list [data-module-id="'+name+'"]');
    function verify(files,extra,stage) {
      const n=Number(files>0)+Number(extra>0);
      check(getHomeElements().stats.textContent===count(n),stage+': Home '+getHomeElements().stats.textContent);
      check(owner(id)?.fileCount===files && owner(id+'_extra')?.fileCount===extra,stage+': owners');
      check(owner('kp')?.fileCount===0 && !owner('empty') && !card('empty'),stage+': installed != active');
      check(moduleInfoCache.length===3 && document.querySelectorAll('#modules-list .module-card').length===3,
            stage+': filtering');
      const chip=card(id).querySelector('.files-chip');
      check(files ? chip.textContent.trim()===translate('modules_injected_files',{count:files}) :
                    chip.style.display==='none',stage+': file count chip');
      check(card(id).querySelector('.btn-hot-action').classList.contains('unload')===(files>0),stage+': action');
    }
    check(fixture.calls.filter(c=>c.includes('module list')).length===1,'one fresh initial CLI read');
    check(externalSnapshots.size===0,'no restore history');
    verify(1,0,'cold start '+fixture.initialRoot);
    const show=async rules=>{data.rules=rules;await loadModules();};
    await show([]);verify(0,0,'no active rules');
    await show([rule(short+id+'_extra/system/etc/demo')]);verify(0,1,'other owner');
    await show([rule(full+id+'/a'),rule(short+id+'/b','/system/b'),rule(short+id+'_extra/c','/system/c')]);
    verify(2,1,'multiple files, two modules');
    await show([rule('/tmp'+short+id+'/a'),rule(short+id+'2/a'),rule('/adb/modules2/'+id+'/a'),
                rule(short+id+'/../kp/a'),rule(''),rule(short+'unknown/a')]);
    verify(0,0,'invalid or unrelated paths');
    const real=short+id+'/system/etc/demo';
    data.mods=[mod(id,{root:'/elsewhere/'+id})];
    await show([rule(real)]);
    check(owner(id)?.fileCount===0,'do not infer from id alone');
    data.mods=[mod(id),mod('linked',{links:[{virtual:'/system/etc',real:short+id+'/system/etc',dir:true}]})];
    await show([rule(real)]);
    check(owner(id)?.fileCount===0 && owner('linked')?.fileCount===1,'direct link wins over guessed root');
    data.mods=[mod(id),mod('direct',{root:short+id})];
    await show([rule(real)]);
    check(owner(id)?.fileCount===0 && owner('direct')?.fileCount===1,'literal root wins');
    data.mods=[mod(id)];
    data.rules=[rule(short+id+'_extra/a')];
    const filtered=await readModules([id]);
    check(filtered.length===1 && filtered[0].fileCount===0 && fixture.calls.at(-1).endsWith("--only='"+id+"'"),
          'filtered list cannot claim a sibling');
    data.rules=original;
    await loadModules();
    check(owner(id)?.fileCount===1 && getHomeElements().stats.textContent===count(1),'final count');
    check(!fixture.calls.some(c=>/ (load|unload|add|del) /.test(c)),'display only');
    report.textContent='PASS '+checks+' fresh WebUI checks: '+fixture.initialRoot;
  } catch(e) { report.textContent='FAIL '+e.stack; }
},1500);
"""


if __name__ == '__main__':
    short = '--short' in sys.argv
    if short:
        sys.argv.remove('--short')
    root = '/adb/modules/' if short else '/data/adb/modules/'
    oracle = regression.oracle
    oracle.FIXTURE += f"\nfixture.initialRoot='{root}';\n" + FIXTURE
    oracle.TEST = TEST
    oracle.main()
