#!/usr/bin/env python3
"""Exercise the packaged options page in a narrow window with a mock theme.json."""
import test_nomount_dev099_dom as browser

browser.FIXTURE += r'''
localStorage.setItem('nm_locale','zh');
const originalExec = ksu.exec;
ksu.exec = function(command, unused, key) {
  if (!command.includes('/theme.json')) return originalExec(command, unused, key);
  if (command.includes('base64 -d')) {
    sessionStorage.disk = atob(command.match(/echo "([^"]+)"/)[1]);
    setTimeout(()=>window[key](0,'',''),0);
  } else if (command.startsWith('cat ')) {
    setTimeout(()=>window[key](0,sessionStorage.disk || '',''),0);
  } else throw new Error(command);
};
'''
browser.TEST = r'''
setTimeout(async () => {
  const report=document.createElement('pre');
  report.id='dev099-result';report.hidden=true;document.body.append(report);
  let checks=0;
  function check(ok,msg){ if(!ok) throw new Error(msg); checks++; }
  try {
    document.querySelector('[data-target="view-options"]').click();
    await loadOptions();
    const card=document.getElementById('expressive-palette-card');
    const toggle=document.querySelector('#setting-expressive input');
    const label=card.querySelector('h3');
    const surface=()=>document.documentElement.style.getPropertyValue('--md-sys-color-surface-container');
    check(label.textContent==='鲜艳配色' && toggle.getAttribute('aria-label')===label.textContent,'Chinese label');
    check(!document.getElementById('adv-slider-l') && document.getElementById('adv-slider-s'),'sliders');
    if (!sessionStorage.disk) {
      check(toggle.checked && surface(),'default palette');
      const bright=surface();
      toggle.click();
      check(!toggle.checked && localStorage.nm_expressive==='false','switch off');
      check(surface()!==bright && JSON.parse(sessionStorage.disk).expressive===false,'colors and disk');
      sessionStorage.first=checks;
      localStorage.removeItem('nm_expressive');
      location.reload();
      return;
    }
    check(!toggle.checked && localStorage.nm_expressive==='false','restored without cached preference');
    const neutral=surface();
    toggle.click();
    check(toggle.checked && localStorage.nm_expressive==='true','switch on');
    check(neutral!==surface() && JSON.parse(sessionStorage.disk).expressive===true,'bright palette and disk');
    for(const lang of ['fr','uk']){
      await setAppLocale(lang,false);
      check(activeLocale===lang && Object.keys(translationsCache[lang]).length>50,lang+' loaded');
    }
    delete translationsCache.uk.expressive_palette;
    await setAppLocale('uk',false);
    check(label.textContent===translationsCache.en.expressive_palette,'English fallback');
    await setAppLocale('zh',false);
    card.scrollIntoView({block:'center'});
    await new Promise(r=>setTimeout(r,500));
    const rect=card.getBoundingClientRect(), box=card.querySelector('label').getBoundingClientRect();
    check(rect.top>=0 && rect.bottom<=innerHeight && rect.left>=0 && rect.right<=innerWidth,'card bounds');
    check(box.right<=rect.right && box.left>=label.getBoundingClientRect().right && box.width>0,'switch bounds');
    check(document.documentElement.scrollWidth<=innerWidth,'horizontal overflow');
    report.textContent='PASS '+(checks+Number(sessionStorage.first))+' checks; theme reload, locales, viewport '+innerWidth+'x'+innerHeight;
  } catch(e) {report.textContent='FAIL '+e.stack;}
},600);
'''
if __name__ == '__main__':
    browser.main(window_size='390,844')
