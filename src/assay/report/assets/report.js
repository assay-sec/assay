function renderReport(root,D,hooks){
hooks=hooks||{};
var U=D.ui,SEV=['critical','high','medium','low','info'];
function h(tag,cls,text){var e=document.createElement(tag);if(cls)e.className=cls;
if(text!==undefined&&text!==null)e.textContent=String(text);return e}
function add(p){for(var i=1;i<arguments.length;i++){if(arguments[i])p.appendChild(arguments[i])}return p}
function fmt(s,o){return s.replace(/\{(\w+)\}/g,function(m,k){return o[k]})}
function clear(e){while(e.firstChild)e.removeChild(e.firstChild)}
function exitText(r){var m,tail='';r=String(r);
if((m=/^(.*?); (\d+) expired suppression\(s\): (.+)$/.exec(r))){r=m[1];tail=fmt(U.x_expired_sup,{n:m[2],list:m[3]})}
if((m=/^(.*) \((\d+) suppressed\)$/.exec(r))){r=m[1];tail=fmt(U.x_suppressed,{n:m[2]})+tail}
return exitBase(r)+tail}
function exitBase(r){var m;
if((m=/^gate failed: (\d+) finding\(s\) at or above (\w+)(?:, (\d+) verified credential\(s\))?(?:; also incomplete: (.+) failed)?$/.exec(r))){
var o=fmt(U.x_gate_failed,{n:m[1],sev:m[2]});if(m[3])o+=fmt(U.x_verified,{n:m[3]});
if(m[4])o+=fmt(U.x_also_incomplete,{tools:m[4]});return o}
if((m=/^scan incomplete: (.+) failed$/.exec(r)))return fmt(U.x_incomplete,{tools:m[1]});
if(r==='gate passed (--fail-on never)')return U.x_passed_never;
if((m=/^gate passed: no finding at or above (\w+)$/.exec(r)))return fmt(U.x_passed,{sev:m[1]});
return r}
function statusText(v){return U['st_'+v]||v}
var state={severity:'',kind:'',tool:'',text:'',fresh:(D.introduced||0)>0};
function kindText(k){return U['k_'+k]||k}
function every(g){return g.occurrences.concat(g.extra)}
// some occurrences of a group: they are sorted, so the first one gives the severity and the title
function part(g,list){var c=Object.assign({},g);c.occurrences=list.slice(0,D.limit);c.extra=list.slice(D.limit);c.count=list.length;
c.severity=list[0].severity;c.title=list[0].title;return c}
function matches(g,anySeverity){
if(state.fresh){var fresh=every(g).filter(function(o){return o.new});if(!fresh.length)return null;
if(fresh.length<g.count)g=part(g,fresh)}
if(state.severity&&!anySeverity){var same=every(g).filter(function(o){return o.severity===state.severity});
if(!same.length)return null;if(same.length<g.count)g=part(g,same)}
if(state.kind&&g.kind!==state.kind)return null;
if(state.tool&&g.tools.indexOf(state.tool)<0)return null;
var n=state.text.trim().toLowerCase();
if(!n)return g;
var head=[g.title,g.rule_id||'',g.key].join(' ').toLowerCase();
if(head.indexOf(n)>=0)return g;
var kept=every(g).filter(function(o){
return (o.title+' '+o.where).toLowerCase().indexOf(n)>=0});
return kept.length?part(g,kept):null}
function inline(parent,spans){spans.forEach(function(s){
var tag=s.t==='strong'?'strong':s.t==='em'?'em':s.t==='code'?'code':'span';
add(parent,h(tag,null,s.v))})}
var CTL_SYM={passed:'✓',failed:'✗',unknown:'?',accepted:'∼'};
function ctlBadge(r){var s=r.shown,t=r.accepted_failed?U.ctl_accepted_failed:U['ctl_'+s];
var b=h('span','ctl-badge ctl-'+s,CTL_SYM[s]+' '+t);return b}
function ctlRow(r){var tr=h('tr');
add(tr,h('td',null,r.id),h('td',null,r.asvs),h('td',null,r.title));
var st=h('td');add(st,ctlBadge(r));
if(r.accept_expired)add(st,h('div','muted',fmt(U.ctl_accept_expired,{expires:r.accept_expired})));
if(r.reason&&r.shown!=='passed')add(st,h('div','muted',r.accepted_failed?fmt(U.ctl_failed_reason,{reason:r.reason}):r.reason));
if(r.accepted&&!r.accept_expired)add(st,h('div','muted',fmt(U.ctl_accept,{reason:r.accepted.reason,expires:r.accepted.expires||'-',source:r.accepted.source||'-'})));
add(tr,st);
var ev=h('td');
if(!r.evidence.length)add(ev,h('span','muted',U.ctl_no_evidence));
r.evidence.forEach(function(e){add(ev,h('div',null,e.where||'-'))});
if(r.evidence_more)add(ev,h('div','muted',fmt(U.ctl_evidence_more,{n:r.evidence_more})));
var tl=h('td');
r.evidence.forEach(function(e){var x=[e.tool,e.rule].filter(Boolean).join(' / ');if(x)add(tl,h('div',null,x))});
if(r.method)add(tl,h('div','muted',fmt(U.ctl_method,{method:r.method})));
add(tr,ev,tl);return tr}
function ctlTable(rows){var tw=h('div','tablewrap'),tb=h('table'),hr=h('tr');
[U.ctl_col_id,U.ctl_col_asvs,U.ctl_col_title,U.ctl_col_status,U.ctl_col_evidence,U.ctl_col_tool].forEach(function(c){add(hr,h('th',null,c))});
add(tb,hr);rows.forEach(function(r){add(tb,ctlRow(r))});add(tw,tb);return tw}
function accessSection(A){var s=h('section','access');add(s,h('h2',null,U.acc_title),h('p','muted',U.acc_note));
A.notes.forEach(function(n){add(s,h('p','muted',n))});
if(A.items.length){var tw=h('div','tablewrap'),tb=h('table'),hr=h('tr');
[U.acc_col_rule,U.acc_col_path,U.acc_col_state,U.acc_col_replay].forEach(function(c){add(hr,h('th',null,c))});add(tb,hr);
A.items.forEach(function(i){var r=h('tr');add(r,h('td',null,i.rule),h('td',null,i.path),h('td',null,i.state),h('td',null,i.replay||U.acc_no_replay));add(tb,r)});
add(tw,tb);add(s,tw)}
if(A.more)add(s,h('p','muted',fmt(U.ctl_ids_more,{n:A.more})));return s}
function fixesSection(F){var s=h('section','fixes');add(s,h('h2',null,U.fix_title),h('p','muted',F.header.replace(/^fix first \((.*)\):$/,'$1')+'. '+U.fix_note));
var ul=h('ul','fix-list');F.lines.forEach(function(l){add(ul,h('li',null,l))});add(s,ul);return s}
function attackSection(K){var s=h('section','attack-map');add(s,h('h2',null,U.atk_title),h('p','muted',U.atk_note));
K.tactics.forEach(function(x){add(s,h('h3',null,U['atk_t_'+x.tactic]||x.name));var ul=h('ul','attack-list');
x.techniques.forEach(function(t){add(ul,h('li',null,t.id+' '+t.name+' ('+t.count+')'))});add(s,ul)});
add(s,h('p','muted',fmt(U.atk_totals,{unmapped:K.unmapped,nocwe:K.no_cwe})));
if(K.unmapped)add(s,h('p','muted',fmt(U.atk_unmapped_hint,{n:K.unmapped})));return s}
function controlsSection(C){var s=h('section','controls');add(s,h('h2',null,U.ctl_title));
if(C.not_run){add(s,h('p','muted',fmt(U.ctl_not_run,{flag:C.flag})));return s}
if(C.invalid){add(s,h('p','muted',C.too_large?fmt(U.ctl_too_large,{n:C.too_large}):U.ctl_invalid));return s}
add(s,h('p','muted',fmt(U.ctl_standard,{standard:C.standard,level:C.level})));
var ch=h('div','chips');['passed','failed','unknown','accepted'].forEach(function(k){
add(ch,h('span','chip ctl-'+k,CTL_SYM[k]+' '+C.counts[k]+' '+U['ctl_'+k]))});add(s,ch);
if(C.accepted_failed)add(s,h('p','muted ctl-accepted-failed',fmt(U.ctl_accepted_failed_n,{n:C.accepted_failed})));
add(s,h('p','muted',fmt(U.ctl_coverage,C.coverage)));
add(s,h('p','muted',U.ctl_advisory+(C.gate&&C.gate_ids.length?' '+fmt(U.ctl_gated,{ids:C.gate_ids.join(', ')}):'')));
if(C.unreadable)add(s,h('p','muted',fmt(U.ctl_unreadable,{n:C.unreadable})));
if(C.not_shown)add(s,h('p','muted',fmt(U.ctl_not_shown,{n:C.not_shown})));
add(s,ctlTable(C.l1));
if(C.unknown_groups.length){add(s,h('h3',null,U.ctl_unknown_why));var ul=h('ul');
C.unknown_groups.forEach(function(g){add(ul,h('li',null,g.reason+' ('+g.count+'): '+g.ids.join(', ')+(g.more?' '+fmt(U.ctl_ids_more,{n:g.more}):'')))});
if(C.unknown_groups_more)add(ul,h('li','muted',fmt(U.ctl_groups_more,{n:C.unknown_groups_more})));add(s,ul)}
if(C.l2.length){add(s,h('h3',null,U.ctl_l2),h('p','muted',U.ctl_l2_note),ctlTable(C.l2))}
add(s,h('p','muted ctl-attr',U.ctl_attr));return s}
function guide(g){
var box=h('div','guide');add(box,h('strong',null,U.guide));
g.guide.forEach(function(b){
if(b.t==='p'){var p=h('p');inline(p,b.i);add(box,p)}
else if(b.t==='ul'||b.t==='ol'){var l=h(b.t);b.items.forEach(function(it){var li=h('li');inline(li,it);add(l,li)});add(box,l)}
else if(b.t==='code'){add(box,add(h('pre'),h('code',null,b.v)))}});
return box}
var HOSTS={'nvd.nist.gov':1,'www.cve.org':1,'github.com':1,'osv.dev':1,'cwe.mitre.org':1};
function safeUrl(u){try{var x=new URL(u);return x.protocol==='https:'&&HOSTS[x.hostname]===1}catch(e){return false}}
function link(l){if(!l||!safeUrl(l.url))return h('span',null,l&&l.id);
var a=h('a',null,l.id);a.setAttribute('href',l.url);a.setAttribute('rel','noopener noreferrer');a.setAttribute('target','_blank');return a}
function pct(x){return Math.round(x*100)}
function intel(n){
var box=h('div','intel');add(box,h('strong',null,U.intel+': '));
var seen={},first=true;
(n.links||[]).forEach(function(l){var k=l.id;if(seen[k]&&l.kind==='cve')return;seen[k]=1;
if(!first)add(box,document.createTextNode(' '));first=false;add(box,link(l))});
var bits=[];
(n.cvss||[]).forEach(function(c){bits.push(fmt(U.intel_cvss,{score:c.score===null?'n/a':c.score,severity:c.severity||''}).trim()+' '+c.vector)});
if(n.kev)bits.push(n.kev.due?fmt(U.intel_kev,{day:n.kev.due}):U.intel_kev_nodue);
if(n.kev&&n.kev.ransomware==='known')bits.push(U.intel_ransom);
if(n.epss)bits.push(fmt(U.intel_epss,{n:pct(n.epss.score),p:pct(n.epss.percentile)}));
(n.fixed_in||[]).forEach(function(f){bits.push(fmt(U.intel_fixed,{versions:f.versions.join(', ')}))});
bits.push(fmt(U.intel_affected,{value:n.affected_check}));
if(n.withdrawn)bits.push(U.intel_withdrawn);
if(n.as_of)bits.push(fmt(U.intel_asof,{day:n.as_of}));
if(n.status==='offline_stale'&&n.age_days!==undefined)bits.push(fmt(U.intel_old,{n:n.age_days}));
bits.forEach(function(b){var s=h('span','badge intel-bit',b);if(/^KEV/.test(b))s.className+=' intel-kev';add(box,document.createTextNode(' '),s)});
var names=n.cwe_names||{};Object.keys(names).forEach(function(k){add(box,h('div','muted',k+': '+names[k]))});
if(n.summary)add(box,h('div','muted',n.summary));
return box}
function same(rows){var box=h('section','same-advisory');add(box,h('h2',null,U.same_title));
var ul=h('ul');rows.forEach(function(r){var li=h('li');
add(li,r.links&&r.links[0]?link(r.links[0]):h('span',null,r.canonical),
h('span',null,' '+fmt(U.same_tail,{package:r.package,version:r.version,tools:r.tools.join(', ')})));
add(li,h('span','muted',' ('+r.findings.map(function(f){return f.severity}).join(', ')+')'));add(ul,li)});
add(box,ul);return box}
function attack(a){var box=h('section','attack');
add(box,h('h3',null,U.attack_title),h('div','badge attack-label',U.attack_label));
if(a.status!=='unverified'){add(box,h('div','muted',fmt(U.attack_none,{reason:U['attack_reason_'+a.reason]||a.reason})));return box}
var s=a.scenario,w=a.based_on;
if(a.model)add(box,h('div','muted',fmt(U.attack_model,{model:a.model,driver:a.driver})));
add(box,h('strong',null,U.attack_pre));var ul=h('ul');s.preconditions.forEach(function(p){add(ul,h('li',null,p))});add(box,ul);
add(box,h('div',null,U.attack_input+': '+s.attacker_input));
add(box,h('div',null,U.attack_payload+': '),add(h('pre'),h('code',null,s.example_payload)));
add(box,h('div',null,U.attack_effect+': '+s.effect),h('div',null,U.attack_fix+': '+s.fix));
add(box,h('div','muted',fmt(U.attack_based,{path:w.path,start:w.start,end:w.end})),h('div','muted',U.attack_note));
return box}
function evPre(text,hits){var pre=h('pre'),code=h('code'),at=0;
(hits||[]).forEach(function(m){var st=Math.max(at,Math.min(text.length,m.start|0)),en=Math.min(text.length,m.end|0);
if(en<=st)return;if(st>at)add(code,document.createTextNode(text.slice(at,st)));
add(code,h('mark','ev-hit',text.slice(st,en)));at=en});
if(at<text.length||!text.length)add(code,document.createTextNode(text.slice(at)));
return add(pre,code)}
function evRow(box,label,value){if(value!==null&&value!==undefined&&value!=='')add(box,h('div','muted',label+': '+value))}
function evRole(r){var m=/^run(\d+)$/.exec(String(r));return m?fmt(U.ev_role_run,{n:m[1]}):(U['ev_role_'+r]||r)}
function evControl(c){if(!c)return U.ev_not_recorded;
if(c.timed_out)return U.ev_control_timeout;
if(c.exit===null||c.exit===undefined)return U.ev_control_noexit;
return fmt(c.exit===0?U.ev_control_passed:U.ev_control_failed,{code:c.exit})}
function evTwin(t){if(!t)return U.ev_not_recorded;
if(t.skipped)return fmt(U.ev_twin_skipped,{reason:t.skipped});
var x=fmt(t.exit===null||t.exit===undefined?U.ev_twin_noexit:U.ev_twin_value,{value:t.benign_value,exit:t.exit});
if(t.signature==='absent')x+=' - '+U.ev_sig_absent;else if(t.signature==='present')x+=' - '+U.ev_sig_present;
return x}
function evSize(b){if(typeof b.len!=='number')return U.ev_size_unknown;
return b.truncated?fmt(U.ev_bytes_partial,{shown:Math.min(b.len,65536),total:b.len}):fmt(U.ev_bytes_complete,{n:b.len})}
function evExchange(e,matches){var d=h('details','ev-exchange');
add(d,h('summary',null,evRole(e.role)+' '+(e.method||'')+' '+(e.path||'')+(e.query?'?'+e.query:'')+' '+(e.status===null||e.status===undefined?'':e.status)));
if(e.query){evRow(d,U.ev_query_raw,e.query);evRow(d,U.ev_query_decoded,e.query_decoded)}
if(e.req_body_head)evRow(d,U.ev_req_body,e.req_body_head);
Object.keys(e.resp_headers||{}).forEach(function(k){evRow(d,k,e.resp_headers[k])});
var b=e.resp_body||{};add(d,h('div','muted',U.ev_body+' ('+evSize(b)+')'));
if(b.head)add(d,evPre(b.head,matches.filter(function(m){return m.exchange===e.role})));
if(b.cut)add(d,h('div','muted',U.ev_cut_here));
return d}
function evText(box,title,part){add(box,h('div',null,title+(part&&part.path?' ('+part.path+')':'')));
if(!part){add(box,h('div','muted',U.ev_not_recorded));return}
add(box,evPre(part.content||part.head||''));if(part.truncated||part.cut)add(box,h('div','muted',U.ev_cut_here))}
function evProof(box,pr){add(box,h('h4',null,U.ev_proof));
var v=pr.replayed&&pr.reliability?fmt(U.ev_reproduced,{reliability:pr.reliability}):(pr.verdict||U.ev_not_recorded);
if(typeof pr.runs==='number')v+=' - '+fmt(U.ev_runs,{passed:pr.passed,runs:pr.runs});
evRow(box,U.ev_verdict,v);
var or=pr.oracle||{};if(or.check)evRow(box,U.ev_oracle,or.check+' -> '+(or.result||'-'));
(or.matches||[]).forEach(function(m){evRow(box,U.ev_match,fmt(U.ev_match_at,{exchange:evRole(m.exchange),start:m.start,end:m.end})+': '+m.excerpt)});
evRow(box,U.ev_control,evControl(pr.control));evRow(box,U.ev_twin,evTwin(pr.twin));
var bad=((pr.quotes||{}).items||[]).filter(function(q){return q&&q.state==='not_found'});
if(bad.length){add(box,h('div','muted',U.ev_account_unverified));
bad.forEach(function(q){add(box,h('div','muted',q.method+' '+q.path))})}
var ex=pr.exchanges||[];add(box,h('h5',null,U.ev_exchanges));
if(!ex.length)add(box,h('div','muted',U.ev_not_recorded));
ex.forEach(function(e){add(box,evExchange(e,or.matches||[]))});
evText(box,U.ev_poc,pr.poc);evText(box,U.ev_log,pr.replay_log)}
function evTool(box,t){add(box,h('h4',null,fmt(U.ev_tool,{name:t.name})));
if(!t.matched){add(box,h('div','muted',U.ev_tool_no_record));if(t.stored_evidence)add(box,evPre(t.stored_evidence));return}
Object.keys(t).forEach(function(k){var v=t[k];
if(k==='name'||k==='matched'||v===null||v===undefined||v==='')return;
if(k==='verified')return;
if(typeof v==='string'||typeof v==='number'||typeof v==='boolean'){
if(k==='curl_command'||k==='matched_lines'||k==='attack'||k==='description'||k==='solution'||k==='other_info'||k==='evidence')
{add(box,h('div','muted',k+':'),evPre(String(v)))}else evRow(box,k,v)}
else if(k==='references'&&Array.isArray(v)){add(box,h('div','muted',k+':'));
v.forEach(function(u){add(box,link({id:u,url:u}),document.createTextNode(' '))})}
else if(k==='techniques'&&Array.isArray(v)){v.forEach(function(x){evRow(box,k,x.type+': '+x.payload)})}
else if(k==='metavariables'&&typeof v==='object'){Object.keys(v).forEach(function(n){evRow(box,n,v[n])})}
else if(typeof v==='object'&&typeof v.head==='string'){add(box,h('div','muted',k+' ('+evSize(v)+'):'),evPre(v.head));if(v.cut)add(box,h('div','muted',U.ev_cut_here))}
else if(typeof v==='object'&&typeof v.content==='string')evText(box,k,v)});
if('verified' in t)evRow(box,U.ev_verification,t.verified===true?U.ev_verified:t.verified===false?U.ev_not_verified:U.ev_not_recorded)}
function evAdvisory(box,n){add(box,h('h4',null,U.ev_advisory));
evRow(box,U.ev_published,n.published);evRow(box,U.ev_modified,n.modified);
evRow(box,U.ev_sources,(n.sources||[]).map(function(x){return x.name+(x.fetched?' ('+x.fetched+')':'')}).join(', '));
(n.cvss||[]).forEach(function(c){evRow(box,'CVSS '+(c.source||''),(c.score===null||c.score===undefined?'n/a':c.score)+' '+c.vector)});
(n.fixed_in||[]).forEach(function(f){evRow(box,U.ev_fixed_in,f.package+' '+f.versions.join(', '))})}
function evStep(st){var li=h('li');
var meta=[fmt(U.ev_step,{n:st.n})];
if(st.exit_code!==null&&st.exit_code!==undefined)meta.push(fmt(U.ev_exit,{code:st.exit_code}));
if(typeof st.duration_s==='number')meta.push(fmt(U.ev_duration,{s:st.duration_s}));
if(st.truncated)meta.push(U.ev_cut_here);
add(li,h('div','muted',meta.join(' - ')));
if(st.reasoning)add(li,h('div',null,st.reasoning));
if(st.command)add(li,evPre(st.command));
['stdout','stderr'].forEach(function(k){if(!st[k])return;var d=h('details');add(d,h('summary',null,U['ev_'+k]),evPre(st[k]));add(li,d)});
return li}
function evTraj(box,tr,id){add(box,h('h4',null,U.ev_traj));
if(!tr.task){add(box,h('div','muted',tr.reason==='not_recorded'?U.ev_not_recorded:U.ev_no_task));return}
add(box,h('div','muted',fmt(U.ev_task,{task:tr.task})));if(tr.hypothesis)add(box,h('div',null,tr.hypothesis));
var steps=tr.steps||[];
if(steps_cut(tr))add(box,h('div','muted',fmt(U.ev_steps_cut,{shown:steps.length,total:tr.total,id:id})));
var ol=h('ol');steps.forEach(function(st){add(ol,evStep(st))});add(box,ol)}
function steps_cut(tr){return(tr.total||0)>(tr.steps||[]).length}
function evBox(o){var d=o.evidence_detail,box=h('details','evidence-block');
add(box,h('summary',null,U.ev_block+(d.cut?' ('+fmt(U.ev_cut,{id:o.id})+')':'')));
if(d.proof)evProof(box,d.proof);
if(d.tool)evTool(box,d.tool);
if(d.flow){add(box,h('h4',null,U.ev_flow));var ol=h('ol');d.flow.forEach(function(st){add(ol,h('li',null,st.path+':'+st.line+' '+(st.message||'')))});add(box,ol)}
if(d.advisory)evAdvisory(box,d.advisory);
if(d.trajectory)evTraj(box,d.trajectory,o.id);
return box}
function occurrence(o,g){
var li=h('li'),head=h('div','r-where');
add(head,h('code',null,o.where));
if(o.new)add(head,h('span','r-new',U.r_new));
if(o.severity!==g.severity)add(head,h('span','badge sev-'+o.severity,o.severity));
add(li,head);
if(o.title!==g.title)add(li,h('div',null,o.title));
if(o.evidence)add(li,add(h('pre'),h('code',null,o.evidence)));
if(o.proof)add(li,h('div','muted',o.proof));
if(o.intel)add(li,intel(o.intel));
var ev=o.grounding&&o.grounding.advisory;
if(ev){var gp=(ev.gaps||[]).map(function(g){return U['gap_'+g]||g});
add(li,h('div','muted',U.evidence+': '+ev.status+'/'+ev.confidence+(gp.length?' ('+U.gaps+': '+gp.join(', ')+')':'')))}
else add(li,h('div','muted',U.evidence_none));
if(o.attack)add(li,attack(o.attack));
if(o.evidence_detail)add(li,evBox(o));
if(o.poc){add(li,h('div',null,U.poc+': '+o.poc.path+(o.poc.reliability?' ('+(o.poc.reliability==='flaky'?'flaky ':'')+o.poc.passed+'/'+o.poc.runs+')':'')));
if(o.poc.oracle)add(li,h('div','muted',o.poc.oracle));
if(o.poc.quotes)add(li,h('div','muted',o.poc.quotes+(o.poc.quotes_result==='found'?' ('+o.poc.quotes_proves+')':'')));
if(o.poc.content)add(li,add(h('pre'),h('code',null,o.poc.content)))}
if(o.triage){var t=o.triage;add(li,h('div',null,U.triage+': '+t.verdict+(t.model?', '+t.model:'')));
add(li,h('div','muted',t.reasoning||''));
if(t.sources&&t.sources.length)add(li,h('div','muted',U.sources+': '+t.sources.join(', ')))}
if(o.note)add(li,h('div','note',U.note+': '+o.note.status+' - '+o.note.text));
if(o.suppression){var sp=o.suppression;
add(li,h('div','note suppression',U.suppression+': '+statusText(sp.status)+' - '+sp.reason+' ('+
(sp.state==='expired'?fmt(U.suppr_expired,{day:sp.until}):fmt(U.suppr_until,{day:sp.until||'never'}))+')'))}
var nz=o.noise;
if(nz&&(nz.hint==='likely_noise'||nz.label)){var why=h('div','noise-why');
add(why,h('strong',null,U.noise_why+': '));
if(nz.label&&nz.label.label==='real')add(why,h('span','noise-label',U.noise_marked_real+'. '));
var wl=h('ul','noise-reasons');nz.signals.forEach(function(sg){
if(sg.effect==='noise')add(wl,h('li',null,sg.text||sg.reason))});add(why,wl);add(li,why)}
if(hooks.occurrence){var extra=hooks.occurrence(o,g.kind);if(extra)add(li,extra)}
return li}
function short(t){t=String(t);var end=t.search(/[.!?]\s/);return t.length>100&&end>20?t.slice(0,end):t}
function group(g){
var d=h('details','group r-'+g.severity),s=h('summary'),line=h('div','r-line'),text=h('div','r-text');
var first=g.occurrences[0]||{},title=short(g.title);
add(text,h('div','r-title',title),
h('div','muted',[kindText(g.kind),g.tools.join(', '),g.count>1?fmt(U.r_times,{n:g.count}):first.where].filter(Boolean).join(' \u00b7 ')));
add(line,h('span','badge sev-'+g.severity,g.severity),text);
if(every(g).some(function(o){return o.new}))add(line,h('span','r-new',U.r_new));
add(d,add(s,line));
var rest=String(g.title).slice(title.length).replace(/^[.!?]\s+/,'');
if(rest)add(d,h('p','r-full',rest));
if(g.cwe_names)Object.keys(g.cwe_names).forEach(function(k){add(d,h('div','muted',k+': '+g.cwe_names[k]))});
var fix=h('div','fix');add(fix,h('strong',null,U.fix+': '),h('span',null,g.fix.text));
if(g.fix.command)add(fix,add(h('pre'),h('code',null,g.fix.command)));add(d,fix);
if(g.guide)add(d,guide(g));
else if(g.guide_error)add(d,h('p','muted',fmt(U.no_guide,{reason:g.guide_error})));
var ul=h('ul','occ');g.occurrences.forEach(function(o){add(ul,occurrence(o,g))});
if(g.extra.length){var more=h('button',null,fmt(U.more,{n:g.extra.length}));
more.type='button';more.addEventListener('click',function(){
g.extra.forEach(function(o){add(ul,occurrence(o,g))});if(more.parentNode)more.parentNode.removeChild(more)});
add(d,ul,more)}else add(d,ul);
if(hooks.group){var gx=hooks.group(g);if(gx){var w=h('div','group-wrap');add(w,d,gx);return w}}
return d}
function isNoise(o){var n=o.noise;return !!n&&n.hint==='likely_noise'&&!n.floor&&o.severity!=='critical'}
function partition(shown){var main=[],noisy=[];
shown.forEach(function(g){var all=g.occurrences.concat(g.extra);
var a=all.filter(function(o){return !isNoise(o)}),b=all.filter(isNoise);
if(a.length)main.push(b.length?part(g,a):g);if(b.length)noisy.push(part(g,b))});
return {main:main,noisy:noisy}}
function noiseGroup(noisy){var d=h('details','noise-group');var n=0,codes={};
noisy.forEach(function(g){g.occurrences.concat(g.extra).forEach(function(o){n++;
o.noise.signals.forEach(function(sg){if(sg.effect==='noise')codes[sg.code]=(codes[sg.code]||0)+1})})});
var s=h('summary');add(s,h('span','noise-title',fmt(U.noise_group,{n:n})));
add(d,s);add(d,h('p','muted',U.noise_hint));
if(!n){add(d,h('p','muted',U.noise_empty));return d}
var cl=h('div','chips');Object.keys(codes).sort().forEach(function(c){
add(cl,h('span','chip',(U['sig_'+c]||c)+': '+codes[c]))});add(d,cl);
noisy.forEach(function(g){add(d,group(g))});return d}
function option(sel,value,label){var o=h('option',null,label);o.value=value;add(sel,o)}
function button(cls,text,run){var b=h('button',cls,text);b.type='button';b.addEventListener('click',run);return b}
function table(cols,rows){var tw=h('div','tablewrap'),tb=h('table'),hr=h('tr');
cols.forEach(function(c){add(hr,h('th',null,c))});add(tb,hr);
rows.forEach(function(cells){var r=h('tr');cells.forEach(function(c){add(r,h('td',null,c))});add(tb,r)});
return add(tw,tb)}
function masthead(){var top=h('header','top');
add(top,add(h('div','r-brand'),h('span','r-mark','assay'),h('h1',null,U.title)));
add(top,button(null,U.theme,function(){var el=document.documentElement;
var dark=el.getAttribute('data-theme')==='dark'||(el.getAttribute('data-theme')!=='light'&&window.matchMedia('(prefers-color-scheme: dark)').matches);
el.setAttribute('data-theme',dark?'light':'dark')}));
return top}
function when(t){var m=/^(\d{4}-\d\d-\d\d)T(\d\d:\d\d):\d\d(?:\.\d+)?(?:Z|\+00:00)$/.exec(String(t));return m?m[1]+' '+m[2]+' UTC':t}
var VERDICT={0:['pass','r_pass'],1:['fail','r_fail'],3:['incomplete','r_incomplete']};
function verdict(){var H=D.header,v=VERDICT[H.exit_code]||['error','r_error'],box=h('section','r-verdict r-v-'+v[0]);
add(box,h('p','r-word',U[v[1]]),h('p','r-reason',exitText(H.exit_reason)));
if(D.introduced!==undefined){var old=Math.max(0,D.counts.total-D.introduced);
add(box,h('p','muted',fmt(D.introduced?U.r_new_line:U.r_new_none,{n:D.introduced,old:old})))}
var dl=h('dl','r-facts');
[[U.target,H.target],[U.commit,H.commit?String(H.commit).slice(0,12):'-'],[U.date,when(H.date)],[U.exit,H.exit_code]].forEach(function(r){
add(dl,add(h('div'),h('dt',null,r[0]),h('dd',null,r[1])))});
return add(box,dl)}
function suppressedSection(SP){var s=h('section');
add(s,h('p','suppressed',fmt(U.suppressed,{n:SP.count,m:SP.expiring,days:SP.within_days,k:SP.expired})));
var spl=h('ul','suppressed-list');SP.items.forEach(function(i){
add(spl,h('li',null,i.status+'  '+i.severity+'  '+i.id+'  '+i.title+' - '+i.reason+' ('+
(i.state==='expired'?fmt(U.suppr_expired,{day:i.until}):fmt(U.suppr_until,{day:i.until||'never'}))+')'))});
if(SP.more)add(spl,h('li','muted',fmt(U.suppr_more,{n:SP.more})));
return add(s,spl)}
function coverageSection(){var s=h('section','r-ran');add(s,h('h2',null,U.r_ran));
function by(status){return D.coverage.filter(function(c){return c.status===status})}
var ran=by('ran'),failed=by('failed'),skipped=by('skipped');
add(s,h('p','muted',fmt(U.r_ran_summary,{ran:ran.length,failed:failed.length,skipped:skipped.length})));
var tools=h('div','chips'),seen={};
failed.concat(ran).forEach(function(c){var key=c.tool+c.status;if(seen[key])return;seen[key]=1;
add(tools,h('span','chip r-t-'+c.status,c.tool+(c.status==='failed'?': '+statusText(c.status):'')))});
add(s,tools);
failed.forEach(function(c){add(s,h('p','note',c.tool+' ('+kindText(c.kind)+'): '+(c.reason||statusText(c.status))))});
var d=h('details','r-fold');
add(d,h('summary',null,U.r_details),table([U.tool,U.kind,U.status,U.reason],
D.coverage.map(function(c){return [c.tool,kindText(c.kind),statusText(c.status),c.reason||'']})));
return add(s,d)}
function hunterSections(s){
if(D.hunt_coverage){var HC=D.hunt_coverage;add(s,h('h2',null,U.hcov_title));
add(s,h('p',null,!HC.recorded?U.hcov_not_recorded:!HC.url_list?fmt(U.hcov_no_list,{n:HC.paths}):
fmt(U.hcov_summary,{known:HC.known,attempted:HC.attempted,missed:HC.not_attempted})));
var hl=h('ul','hunt-coverage');HC.rows.forEach(function(p){add(hl,h('li',null,p))});
if(HC.cut)add(hl,h('li','muted',fmt(U.hcov_cut,{n:HC.cut})));
if(HC.rows.length||HC.cut)add(s,hl)}
if(D.hunt_tasks){var HT=D.hunt_tasks;add(s,h('h2',null,U.htask_title));
add(s,h('p',null,fmt(U.htask_summary,{planned:HT.planned,tested:HT.tested,clean:HT.clean,not_tested:HT.not_tested})));
add(s,table([U.htask_task,U.htask_class,U.htask_target,U.htask_state,U.htask_reason,U.htask_cost,U.htask_evidence],HT.rows.map(function(t){
return [t.id,t['class']||'',t.target,U['htask_state_'+t.state]||t.state,t.reason?(U['htask_reason_'+t.reason]||t.reason):'',
t.cost==null?'':'$'+t.cost.toFixed(4),
t.state==='clean'?fmt(U.htask_clean,{n:t.requests})+' ('+t.evidence.join(', ')+')':t.evidence.join(', ')]})));
if(HT.cut)add(s,h('p','muted',fmt(U.htask_cut,{n:HT.cut})))}
if(D.hunt_egress){var HE=D.hunt_egress;add(s,h('h2',null,U.hegr_title));
add(s,h('p',null,fmt(HE.self_test==='passed'?U.hegr_passed:U.hegr_failed,{blocked:HE.blocked,probes:HE.probes})));
add(s,h('p',null,HE.attempts_blocked==null?U.hegr_not_counted:fmt(U.hegr_attempts,{n:HE.attempts_blocked})));
if(HE.hosts.length){var el=h('ul','hunt-egress');HE.hosts.forEach(function(x){add(el,h('li',null,x))});add(s,el)}}
return s}
function problems(){var s=h('section','r-problems'),head=h('div','r-head');
var tiles=h('div','r-tiles'),bar=h('div','r-bar');
var f=h('div','filters'),kinds={},tools={};
D.groups.forEach(function(g){kinds[g.kind]=1;g.tools.forEach(function(t){tools[t]=1})});
var kind=h('select');kind.id=kind.name='report-kind';option(kind,'',U.kind+': '+U.all);Object.keys(kinds).sort().forEach(function(k){option(kind,k,kindText(k))});
var tool=h('select');tool.id=tool.name='report-tool';option(tool,'',U.tool+': '+U.all);Object.keys(tools).sort().forEach(function(k){option(tool,k,k)});
var q=h('input');q.type='search';q.id=q.name='report-search';q.placeholder=U.search;q.setAttribute('aria-label',U.search);
kind.setAttribute('aria-label',U.kind);tool.setAttribute('aria-label',U.tool);
add(f,q,kind,tool);
if(D.introduced){var lab=h('label','r-check'),box=h('input');box.type='checkbox';box.id=box.name='report-new';box.checked=state.fresh;
box.addEventListener('change',function(){state.fresh=box.checked;draw()});
add(f,add(lab,box,h('span',null,fmt(U.r_new_only,{n:D.introduced}))))}
var status=h('p','muted'),list=h('div','r-list'),open=false;
var all=button('r-plain',U.r_expand,function(){open=!open;all.textContent=open?U.r_collapse:U.r_expand;
list.querySelectorAll('.group').forEach(function(d){d.open=open})});
add(s,bar,tiles,add(head,h('h2',null,U.r_problems),all),f,status,list);
function draw(){
var shown=D.groups.map(function(g){return matches(g)}).filter(Boolean);
var hasNoise=D.groups.some(function(g){return every(g).some(function(o){return !!o.noise})});
var split=hasNoise?partition(shown):null,total=0,cs={};SEV.forEach(function(k){cs[k]=0});
shown.forEach(function(g){every(g).forEach(function(o){if(!o.suppressed)total++})});
// the tiles are the severity filter, so they count what the other filters leave
D.groups.forEach(function(g){g=matches(g,true);if(g)every(g).forEach(function(o){if(!o.suppressed)cs[o.severity]++})});
clear(list);clear(status);clear(tiles);clear(bar);open=false;all.textContent=U.r_expand;
SEV.forEach(function(k){
var b=button('r-tile sev-'+k,null,function(){state.severity=state.severity===k?'':k;draw()});
b.setAttribute('aria-pressed',String(state.severity===k));if(!cs[k])b.className+=' r-zero';
add(tiles,add(b,h('span','r-n',cs[k]),h('span','r-l',k)));
if(cs[k]){var seg=h('span','r-seg r-s-'+k);seg.setAttribute('style','flex-grow:'+cs[k]);add(bar,seg)}});
status.textContent=fmt(U.shown,{shown:shown.length,total:D.groups.length,findings:total});
if(split){var nn=split.noisy.reduce(function(a,g){return a+g.count},0);
status.textContent+='. '+fmt(U.noise_shown,{m:total-nn,n:nn})}
var main=split?split.main:shown;
if(!shown.length)add(list,h('p','muted',U.none));
main.forEach(function(g){add(list,group(g))});
if(split)add(list,noiseGroup(split.noisy))}
kind.addEventListener('change',function(){state.kind=kind.value;draw()});
tool.addEventListener('change',function(){state.tool=tool.value;draw()});
q.addEventListener('input',function(){state.text=q.value;draw()});
draw();return s}
function build(){
if(!hooks.embedded)add(root,masthead());
add(root,verdict());
if(D.fixes)add(root,fixesSection(D.fixes));
add(root,problems());
if(D.suppressed)add(root,suppressedSection(D.suppressed));
add(root,coverageSection());
add(root,hunterSections(h('section')));
var EN=D.evidence_note;if(EN){var en=h('div','muted');if(EN.timelines)add(en,h('p',null,U.ev_dropped_timelines));if(EN.details)add(en,h('p',null,U.ev_dropped_details));if(EN.omitted)add(en,h('p',null,fmt(U.ev_omitted,{n:EN.omitted})));add(root,en)}
if(D.access)add(root,accessSection(D.access));
if(D.controls)add(root,controlsSection(D.controls));
if(D.attack)add(root,attackSection(D.attack));
if(D.same_advisory&&D.same_advisory.length)add(root,same(D.same_advisory))}
build()}
