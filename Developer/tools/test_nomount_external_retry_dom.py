#!/usr/bin/env python3
"""Run the WebUI DOM regression with a partial withdrawal/restore through actual card clicks."""
import test_nomount_dev111_dom as regression

oracle = regression.oracle
extra = r"""
  {
    const id = 'external_demo';
    const modRoot = MOD_DIR + '/' + id;
    const entries = [
      {virtual:'/system/a', real:modRoot+'/one'},
      {virtual:'/system/b', real:modRoot+'/two', uid:300, uid_end:300},
      {virtual:'/system/b', real:modRoot+'/three', uid:400, uid_end:410, deny_start:405, deny_end:406}
    ];
    const scopes = ['', '--uid 300 ', '--uid-range 400-410 --uid-excluded 405-406 '];
    const cmd = (op, i) => NM_BIN+' rule '+op+' '+scopes[i]+"'"+entries[i].virtual+"'"+
        (op==='add' ? " '"+entries[i].real+"'" : '');
    const live = new Set([0,1,2]), changes = [];
    let failAt = cmd('del',1);
    const originalExec = window.ksu.exec;
    fixture.moduleData = {mods:[{modId:id,realName:'外部模块',root:modRoot,hasInjectable:false,
                                disable:false,skipMount:false,links:[]}],rules:[]};
    const sync = () => { fixture.moduleData.rules = Array.from(live,i=>entries[i]); };
    sync();
    window.ksu.exec = function(command,unused,key) {
      if (!command.startsWith(NM_BIN+' rule ')) return originalExec.call(this,command,unused,key);
      const respond = (code,out='',err='')=>setTimeout(()=>window[key](code,out,err),0);
      if (command===NM_BIN+" rule list --json --mod='"+id+"'") return respond(0,JSON.stringify(fixture.moduleData.rules));
      if (command===failAt) { failAt=null; return respond(1,'','fixture: partial'); }
      const del = command.startsWith(NM_BIN+' rule del ');
      const i = entries.findIndex((r,k)=>cmd(del?'del':'add',k)===command);
      if (i<0 || live.has(i)!==del) return respond(1,'','unknown or duplicate action: '+command);
      if (del) live.delete(i); else live.add(i);
      changes.push((del?'-':'+')+i);
      sync(); respond(0);
    };
    const button = ()=>document.querySelector('#modules-list .btn-hot-action');
    const act = async (unload, expected, error=false) => {
      const b = button(), count = fixture.toasts.length;
      check(b.classList.contains('unload')===unload,'retry direction');
      b.click();
      check(b.disabled,'button waits for result');
      await waitFor(()=>!b.disabled);
      check(fixture.toasts.length===count+Number(error),'error feedback');
      check([...live].join(',')===expected,'live rules: '+expected+' got '+[...live]);
      const chip = document.querySelector('#modules-list .files-chip');
      check(live.size ? chip.textContent.includes(String(live.size)) : chip.style.display==='none','actual active count');
    };
    await loadModules();
    check(!!document.querySelector('#modules-list .external-chip'),'external card visible');
    await act(true,'1,2',true);
    await act(true,'');
    failAt = cmd('add',1);
    await act(false,'0',true);
    await loadModules();
    await act(false,'0,1,2');
    check(changes.join(',')==='-0,-1,-2,+0,+1,+2','no duplicate DEL or ADD across retries');
    check(!externalSnapshots.has(id),'completed restore releases prior snapshot');
    live.delete(0);sync();await loadModules();
    await act(true,'');
    await act(false,'1,2');
    check(changes.slice(6).join(',')==='-1,-2,+1,+2','new cycle cannot revive removed rules');
    window.ksu.exec = originalExec;
    await new Promise(requestAnimationFrame);
  }
"""
marker = "  report.textContent='PASS '+checks"
assert oracle.TEST.count(marker) == 1
oracle.TEST = oracle.TEST.replace(marker, extra + '\n' + marker, 1)

if __name__ == '__main__':
    oracle.main()
