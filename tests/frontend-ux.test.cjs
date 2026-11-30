/* Exercise dashboard navigation, filtering and scan feedback in the DOM. */
const {parseHTML}=require('../.test-deps/node_modules/linkedom');
const fs=require('node:fs');
const vm=require('node:vm');
const assert=require('node:assert/strict');
const {document,window}=parseHTML('<html><body></body></html>');
const selectValue=Object.getOwnPropertyDescriptor(window.HTMLSelectElement.prototype,'value');
Object.defineProperty(window.HTMLSelectElement.prototype,'value',{get:selectValue.get,set(value){for(const option of this.querySelectorAll('option'))option.selected=false;const chosen=[...this.querySelectorAll('option')].find(option=>option.value===value);if(chosen)chosen.selected=true;}});
let focused;
window.HTMLElement.prototype.focus=function(){focused=this;};
Object.defineProperty(Object.getPrototypeOf(document.createElement('details')),'open',{get(){return this.hasAttribute('open');},set(value){if(value)this.setAttribute('open','');else this.removeAttribute('open');},configurable:true});
vm.runInNewContext(fs.readFileSync('custom_components/ha_security/www/ha-security-card.js','utf8'),{HTMLElement:window.HTMLElement,customElements:window.customElements,window,setInterval:()=>1,clearInterval:()=>{},CustomEvent:window.CustomEvent});
const card=document.createElement('ha-security-card');document.body.appendChild(card);card.setConfig({});
const root=card.shadowRoot;
Object.defineProperty(root,'activeElement',{configurable:true,get:()=>focused});
const requests=[];
const rows=[{id:'hall',kind:'rest_action',user_id:'u',user_name:'Sample user',token_id:'token',domain:'light',service:'turn_on',entity_ids:['light.hall']},{id:'kitchen',kind:'rest_action',user_id:'u',user_name:'Sample user',token_id:'token',domain:'light',service:'turn_off',entity_ids:['light.kitchen']}];
let fail,scanResponse={response:{success:true}};
const callWS=async request=>{
 requests.push(request);
 if(fail)throw fail;
 if(request.service==='scan_now')return await scanResponse;
 if(request.type==='logbook/get_events')return [{when:1791498600,entity_id:'light.hall',state:'on',context_user_id:'u'},{when:1791498601,entity_id:'light.kitchen',state:'off',context_user_id:'u'}];
 const filtered=rows.filter(row=>!request.service_data.text || JSON.stringify(row).includes(request.service_data.text));
 return {response:{records:filtered,total:filtered.length,activity_api_version:2,credential_options:[{token_id:'token',user_id:'u',label:'Automation'}]}};
};
const entry=(metric,attributes,state='1')=>({entity_id:metric,state,last_updated:'initial',attributes:{ha_security_metric:metric,...attributes}});
const notice={id:'change',kind:'network_notice',token_id:'token',user_id:'u',credential_label:'Automation',network_changed:true,previous_network:{organisation:'Home ISP'},current_network:{organisation:'Other ISP'},messages:['Network changed']};
card.hass={states:Object.fromEntries([entry('overview',{tracking_status:'observing',login_tracking_status:'observing',network_notices:[notice],network_notices_total:1}),entry('refresh_tokens',{user_id:'u',user_name:'Sample user'}),entry('global_successful_logins_24h',{security_status:'normal'})].map(row=>[row.entity_id,row])),callWS};
const tick=()=>new Promise(resolve=>setImmediate(resolve));
(async()=>{
 assert.equal(root.querySelector('[data-id="overview"]').open,true);
 assert.ok(root.querySelector('[data-id="overview"]').compareDocumentPosition(root.querySelector('.tabs')) & 4,'Overview belongs above navigation');
 root.querySelector('[data-id="overview"]').open=false;card.render(true);
 assert.equal(root.querySelector('[data-id="overview"]').open,false);
 card.selectTab('history');assert.equal(root.querySelector('[data-id="overview"]').open,false);
 root.querySelector('[data-id="overview"]').open=true;card.selectTab('live');
 assert.equal(root.querySelector('[data-id="overview"]').open,true);

 assert.ok(card.row({session_id:'known',security_level:'normal'},[],new Set()).includes('No concern detected within observed coverage.'));
 assert.ok(card.row({session_id:'unmatched',security_level:'unknown'},[],new Set()).includes('No matching login was observed'));

 for(const tab of root.querySelectorAll('[role="tab"]')){
  const panel=root.getElementById(tab.getAttribute('aria-controls'));
  assert.ok(panel);assert.equal(panel.getAttribute('aria-labelledby'),tab.id);
  assert.equal(tab.getAttribute('tabindex'),tab.dataset.tab==='live'?'0':'-1');
 }
 assert.equal(root.querySelectorAll('[role="tabpanel"]:not([hidden])').length,1);
 const key=(tab,key)=>{const event=new window.Event('keydown',{cancelable:true});Object.defineProperty(event,'key',{value:key});root.querySelector(`[data-tab="${tab}"]`).dispatchEvent(event);assert.ok(event.defaultPrevented);};
 key('live','ArrowRight');assert.equal(card.tab,'history');assert.equal(focused.dataset.tab,'history');
 key('history','Home');assert.equal(card.tab,'live');
 key('live','End');await tick();assert.equal(card.tab,'activity');assert.equal(focused.dataset.tab,'activity');
 card.user='u';card.activityUser='u';card.render();
 const userSelect=root.querySelector('[data-activity-user]');userSelect.value='';userSelect.dispatchEvent(new window.Event('change'));await tick();
 assert.equal(requests.at(-1).service_data.user_id,undefined,'All users must clear the previous account scope');
 assert.equal(root.querySelector('[data-search]'),null);assert.equal(root.querySelector('[data-filter]'),null);
 const search=root.querySelector('[data-activity-search]');search.value='light.hall';search.dispatchEvent(new window.Event('input'));
 root.querySelector('[data-activity-search-form]').dispatchEvent(new window.Event('submit',{cancelable:true}));await tick();
 assert.equal(requests.at(-1).service_data.text,'light.hall');assert.ok(root.querySelector('[data-id="activity-hall"]'));assert.equal(root.querySelector('[data-id="activity-kitchen"]'),null);
 root.querySelector('[data-clear-activity]').click();await tick();assert.equal(requests.at(-1).service_data.text,undefined);assert.ok(root.querySelector('[data-id="activity-kitchen"]'));
 card.activityMode='user';card.activityQuery='light.hall';await card.loadActivity();assert.equal(card.activityResult.total,1);assert.ok(card.activityResult.records[0].entity_id==='light.hall');
 card.activityQuery='';card.activityMode='actions';card.since='2026-11-30T12:00';card.until='2026-11-29T12:00';
 const before=requests.length;await card.loadActivity();assert.equal(requests.length,before);assert.ok(card.activityError.includes('start date'));
 card.since='';card.until='';fail=new Error('Backend failure');await card.loadActivity();assert.ok(root.querySelector('[role="alert"]').textContent.includes('Backend failure'));assert.ok(!root.querySelector('[role="alert"]').textContent.includes('Administrator'));
 fail={code:'unauthorized',message:'Denied'};await card.loadActivity();assert.ok(card.activityError.includes('Administrator access required'));fail=null;
 card.selectTab('notices');card.query='Home ISP';card.filter='network_change';card.render();root.querySelector('[data-id="change"]').open=true;
 root.querySelector('[data-id="change"] [data-related]').click();await tick();assert.equal(card.tab,'activity');assert.equal(requests.at(-1).service_data.token_id,'token');
 root.querySelector('[data-back-related]').click();assert.equal(card.tab,'notices');assert.equal(card.query,'Home ISP');assert.equal(card.filter,'network_change');assert.ok(root.querySelector('[data-id="change"]').open);
 root.querySelector('[data-clear-filters]').click();assert.equal(card.query,'');assert.equal(card.filter,'all');assert.equal(card.user,'all');
 let finishScan;scanResponse=new Promise(resolve=>{finishScan=resolve;});
 root.querySelector('[data-refresh-dashboard]').click();assert.ok(root.querySelector('[data-refresh-dashboard]').hasAttribute('disabled'));
 const scanCount=requests.filter(request=>request.service==='scan_now').length;card.scanNow();assert.equal(requests.filter(request=>request.service==='scan_now').length,scanCount);
 finishScan({response:{success:true}});await tick();assert.equal(card.scanMessage,'Inventory scanned.');assert.ok(!root.querySelector('[data-refresh-dashboard]').hasAttribute('disabled'));
 scanResponse={response:{success:false}};await card.scanNow();assert.ok(card.scanError.includes('Inventory scan failed'));
 card.disconnectedCallback();
 console.log('Dashboard keyboard tabs, scoped search, reset/back navigation, date validation, errors and real scan feedback passed');
})().catch(error=>{console.error(error);process.exitCode=1;});
