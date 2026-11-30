/* Entity-powered HA Security card. No external requests or dependencies. */
const CARD_VERSION = "0.1.24";
const esc = (value) => String(value ?? "Unknown").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const exact = value => value && !Number.isNaN(Date.parse(value)) ? new Date(value).toLocaleString(undefined, {timeZoneName: "short"}) : "Not observed";
const credentialType = value => ({normal:"Regular refresh-token record",system:"System token record",long_lived_access_token:"Long-lived access-token record"}[value] || `Unknown token type (${value || "unavailable"})`);
const expiry = value => value == null ? "Not available" : exact(typeof value === "number" ? new Date(value * 1000).toISOString() : value);
const ago = value => {
  if (!value || Number.isNaN(Date.parse(value))) return "Not observed";
  const seconds = Math.max(0, Math.floor((Date.now() - Date.parse(value)) / 1000));
  return seconds < 60 ? "Just now" : seconds < 3600 ? `${Math.floor(seconds / 60)} min ago` : seconds < 86400 ? `${Math.floor(seconds / 3600)} hr ago` : `${Math.floor(seconds / 86400)} days ago`;
};
const TAB_NAMES = {live:"Live connections",history:"Session history",credentials:"Credentials",logins:"Login activity",notices:"Network notices",activity:"Activity"};
const friendly = value => ({rest_request:"Authenticated REST read",rest_action:"Authenticated REST service call",ha_inventory:"HA inventory last use",websocket:"WebSocket authentication",new_network:"ISP / network first seen",network_change:"ISP / network changed",country_change:"Country changed",normal:"Normal",review:"Review",likely_issue:"Likely an issue",unknown:"Not assessed"}[value] || String(value || "unknown").replaceAll("_", " "));

// Reconcile by record/control identity. Keep native controls and details mounted.
const domKey = node => node.nodeType === 1 ? ["data-id","data-key","data-user","data-tab","data-mode"].map(key => node.hasAttribute(key) ? `${node.tagName}:${key}:${node.getAttribute(key)}` : "").find(Boolean) || (["INPUT","SELECT"].includes(node.tagName) ? `${node.tagName}:${[...node.attributes].filter(a=>a.name.startsWith("data-")).map(a=>a.name+"="+a.value).join(":")}` : null) : null;
const patchDOM = (current, next, active) => {
  if (current.nodeType !== next.nodeType || current.nodeName !== next.nodeName) {
    current.replaceWith(next.cloneNode(true)); return;
  }
  if (current.nodeType !== 1) { if (current.nodeValue !== next.nodeValue) current.nodeValue = next.nodeValue; return; }
  // A focused select's option list must not change while its native popup is open.
  if (current === active && ["INPUT","SELECT","TEXTAREA"].includes(current.tagName)) return;
  for (const attr of [...current.attributes]) {
    if (attr.name === "open" && current.tagName === "DETAILS") continue;
    if (!next.hasAttribute(attr.name)) current.removeAttribute(attr.name);
  }
  for (const attr of [...next.attributes]) {
    if (attr.name === "open" && current.tagName === "DETAILS") continue;
    if (current.getAttribute(attr.name) !== attr.value) current.setAttribute(attr.name,attr.value);
  }
  const old = [...current.childNodes];
  const used = new Set();
  const keepOrder = current.classList.contains("list") && !!current.querySelector("details[open]");
  let cursor = current.firstChild;
  for (const desired of [...next.childNodes]) {
    const key = domKey(desired);
    let match = key ? old.find(n=>!used.has(n) && domKey(n) === key) : old.find(n=>!used.has(n) && !domKey(n) && n.nodeType === desired.nodeType && n.nodeName === desired.nodeName);
    if (match) { used.add(match); patchDOM(match,desired,active); }
    else { match = desired.cloneNode(true); }
    if (keepOrder) { if (!match.parentNode) current.appendChild(match); }
    else { if (match !== cursor) current.insertBefore(match,cursor); cursor = match.nextSibling; }
  }
  for (const node of old) if (!used.has(node)) node.remove();
};

class HASecurityCard extends HTMLElement {
  constructor() {
    super();
    this.attachShadow({mode: "open"});
    this.tab = "live";
    this.user = "all";
    this.query = "";
    this.filter = "all";
    this.openRows = new Map();
    this.overviewOpen = true;
    this.hiddenCredentials = new Set();
    try { this.hiddenCredentials = new Set(JSON.parse(localStorage.getItem("ha-security-hidden-credentials") || "[]")); } catch {}
    this.credentialOptions = [];
    this.excludedActions = "";
    try { this.excludedActions = localStorage.getItem("ha-security-excluded-actions") ?? this.excludedActions; } catch {}
  }
  setConfig(config) {
    const changed = JSON.stringify(config) !== JSON.stringify(this.config);
    this.config = config;
    if (changed) this.render();
  }
  set hass(hass) {
    this._hass = hass;
    const states = Object.values(hass.states).filter(s => s.attributes.ha_security_metric);
    const signature = states.map(s => `${s.entity_id}:${s.last_updated}`).join("|");
    if (signature !== this.signature) {
      this.signature = signature;
      this.render(true);
    }
  }
  connectedCallback() {
    this.menuPositionHandler ||= () => this.positionCredentialMenu();
    window.addEventListener?.('resize',this.menuPositionHandler);
    window.addEventListener?.('scroll',this.menuPositionHandler,true);
    clearInterval(this.timer);
    this.timer = setInterval(() => {
      if (this.tab === "activity" && !this.activityLoading && !this.until && !(this.activityOffset > 0)) this.loadActivity(0, true);
      else this.render(true);
    }, 30000);
  }
  disconnectedCallback() {
    clearInterval(this.timer);
    window.removeEventListener?.('resize',this.menuPositionHandler);
    window.removeEventListener?.('scroll',this.menuPositionHandler,true);
  }
  getCardSize() { return 10; }
  getGridOptions() { return {columns: 12, rows: "auto"}; }
  entities(metric) { return Object.values(this._hass?.states || {}).filter(s => s.attributes.ha_security_metric === metric); }
  field(label, value) { return `<div><dt>${esc(label)}</dt><dd>${esc(value || "Unknown")}</dd></div>`; }
  moreInfo(entity) { this.dispatchEvent(new CustomEvent("hass-more-info", {detail: {entityId: entity}, bubbles: true, composed: true})); }
  openRelated(data) {
    if (this.tab !== "activity") this.returnView = {tab:this.tab,user:this.user,query:this.query,filter:this.filter};
    this.activityQuery = ""; this.activitySearchDraft = "";
    this.related = {token_id:data.related || null,user_id:data.owner || null,session_id:data.session || null};
    // Date filters from an unrelated investigation must not silently hide this one.
    this.since = ""; this.until = ""; this.nativeContext = null;
    this.activityResult = null; this.tab = "activity"; this.activityMode = "actions";
    return this.loadActivity(0);
  }
  selectTab(tab, focus = false) {
    this.tab = tab;
    this.filter = "all";
    if (tab === "activity") {
      this.related = null; this.returnView = null; this.activityMode = "actions";
      this.activityUser = this.user === "all" ? "" : this.user;
      this.loadActivity(0);
    } else {
      this.activityRequest = (this.activityRequest || 0) + 1;
      this.activityLoading = false;
      this.render();
    }
    if (focus) this.shadowRoot.querySelector(`.tabs [data-tab="${tab}"]`)?.focus?.();
  }
  async scanNow() {
    if (this.scanLoading) return;
    this.scanLoading = true; this.scanError = null; this.scanMessage = "Scanning inventory…";
    this.render();
    try {
      const result = await this._hass.callWS({type:"call_service",domain:"ha_security",service:"scan_now",service_data:{},return_response:true});
      if ((result?.response || result)?.success !== true) throw new Error("Inventory scan failed. Try again or check the Home Assistant logs.");
      this.scanMessage = "Inventory scanned.";
      if (this.tab === "activity") await this.loadActivity(this.activityOffset || 0);
    } catch (error) {
      this.scanError = this.requestError(error);
      this.scanMessage = "";
    } finally { this.scanLoading = false; this.render(); }
  }
  requestError(error) {
    const message = error.message || String(error);
    const code = error.code || "";
    if (/unauthoriz|forbidden|permission|not.allowed/i.test(code + " " + message)) return "Administrator access required. Sign in with an administrator account and try again.";
    if (/unknown_command|service_not_found/.test(code)) return "This action is unavailable. Check that the integration and dashboard versions match.";
    if (/disconnect|network|timeout|connection.*(lost|closed|fail)/i.test(message)) return "Connection to Home Assistant interrupted. Reconnect and try again.";
    return message;
  }
  activityEmpty(result) {
    if (result.source === "ha_activity") return "No HA Activity entries match this user and time range. Recorder retention and filters apply; this is not evidence of no activity.";
    if (this.related && !this.related.token_id) return "The selected record has no captured credential ID. Credential-specific results cannot be retrieved. User history is separate and does not identify its token.";
    if (result.activity_api_version !== 2) return "This backend does not report the current activity API. Install the matching integration and dashboard together before interpreting empty credential results.";
    const scope = result.credential_scope;
    if (scope && !scope.known) return "The selected credential ID is not present in the current inventory or retained observations/connections for this user. This is an unmatched credential, not a confirmed absence of activity.";
    if (this.since || this.until) return "No matching records in this date range. Clear the date filters to inspect all retained records.";
    if (this.activityOffset > 0) return "No records remain on this page. Return to the first page.";
    if (this.activityMode === "actions") return (result.websocket_action_status === "observing" || result.rest_action_status === "observing") ? "No matching REST requests or WebSocket service commands have been captured for this selection yet. Only commands observed after enabling this version are available; older user history cannot supply their token." : "Credential action collection is not observing. Enable WebSocket session tracking and check the diagnostic above. An empty result does not mean this credential was unused.";
    if (this.activityMode === "connections") return "No retained connections match this credential. If you opened this from a live connection, check the credential matching information below; missing records are not evidence that it never connected.";
    return "No retained credential inventory changes match this selection. This section contains first observations, metadata changes and removals—not an action history.";
  }
  async loadActivity(offset = 0, background = false) {
    const previousResult = this.activityResult;
    const request = this.activityRequest = (this.activityRequest || 0) + 1;
    this.activityOffset = offset;
    this.activityLoading = true;
    this.activityError = null;
    const data = {offset, limit: 50};
    const uid = this.related?.user_id || this.activityUser || (this.user !== "all" ? this.user : null);
    if (uid) data.user_id = uid;
    if (this.related?.token_id && this.activityMode !== 'user') data.token_id = this.related.token_id;
    if (this.activityMode === 'actions') { data.category = 'actions'; data.exclude_actions = (this.excludedActions || '').split(',').map(v=>v.trim()).filter(Boolean); }
    if (!["user","context"].includes(this.activityMode)) data.exclude_token_ids = [...this.hiddenCredentials];
    if (this.activityMode === 'direct') data.category = 'inventory';
    if (this.activityQuery) data.text = this.activityQuery;
    try {
      if (this.since) data.since = new Date(this.since).toISOString();
      if (this.until) data.until = new Date(this.until).toISOString();
      if (data.since && data.until && Date.parse(data.since) > Date.parse(data.until)) throw new Error("The start date must be before the end date.");
    } catch (error) {
      this.activityError = error instanceof RangeError ? "Enter a valid date and time." : this.requestError(error);
      this.activityLoading = false; this.render(); return;
    }
    const scopeKey = JSON.stringify([this.activityMode,data,this.nativeContext?.id]);
    if (scopeKey !== this.resultScope) this.activityResult = null;
    this.resultScope = scopeKey;
    if (!background) this.render();
    try {
      if (this.related && !this.related.token_id && !["user","context"].includes(this.activityMode)) {
        this.activityResult = {records:[],total:0,activity_api_version:2};
        this.activityLoading = false; this.render(background); return;
      }
      let result;
      if (this.activityMode === 'user' || this.activityMode === 'context') {
        const actionTime = this.activityMode === 'context' ? this.nativeContext?.timestamp : null;
        const end = data.until || (offset > 0 && this.nativeWindowEnd ? this.nativeWindowEnd : new Date(actionTime ? Math.min(Date.now(),Date.parse(actionTime)+300000) : Date.now()).toISOString());
        const start = data.since || new Date(actionTime ? Date.parse(actionTime)-60000 : Date.parse(end)-86400000).toISOString();
        this.nativeWindowEnd = end;
        if (Date.parse(end) < Date.parse(start) || Date.parse(end)-Date.parse(start) > 86400000) throw new Error('Choose a HA Activity range of up to 24 hours');
        const query = {type:'logbook/get_events',start_time:start,end_time:end};
        if (this.activityMode === 'context' && this.nativeContext?.id) query.context_id = this.nativeContext.id;
        const events = await this._hass.callWS(query);
        const filtered = events.filter(row => (this.activityMode === 'context' || !data.user_id || row.context_user_id === data.user_id) && (!this.activityQuery || JSON.stringify(row).toLowerCase().includes(this.activityQuery.toLowerCase())));
        const rows = filtered.map((row,index)=>({...row,id:`native-${JSON.stringify([row.when,row.entity_id,row.domain,row.state,row.message,row.context_user_id])}`,kind:'ha_activity',user_id:row.context_user_id,user_name:this.entities('refresh_tokens').find(e=>e.attributes.user_id === row.context_user_id)?.attributes.user_name || 'Unknown user',timestamp:typeof row.when === 'number' ? new Date(row.when*1000).toISOString() : row.when})).reverse();
        result = {records:rows.slice(offset,offset+50),total:rows.length,next_offset:offset+50 < rows.length ? offset+50 : null,summary:`Showing ${Math.min(50,Math.max(0,rows.length-offset))} of ${rows.length} HA Activity entries`,source:'ha_activity',coverage:{limitations:this.activityMode === 'context' ? 'HA Activity queried by the recorded action context ID. Related history is contextual evidence, not proof that a device executed the command.' : 'From HA Activity/Recorder. User attribution comes from HA context; specific credential unknown. Recorder filters and retention apply.',start_time:start,end_time:end}};
      } else result = await this._hass.callWS({type:'call_service',domain:'ha_security',service:this.activityMode === 'connections' ? 'query_sessions' : 'query_audit',service_data:data,return_response:true});
      if (request !== this.activityRequest) return;
      this.activityResult = result.response || result;
      if (this.activityResult.credential_options) this.credentialOptions = this.activityResult.credential_options;
      if (background) {
        const field = this.activityResult.records ? "records" : "sessions";
        const updated = this.activityResult[field] || [];
        const open = new Set([...this.shadowRoot.querySelectorAll("details[open]")].map(el=>el.dataset.id));
        for (const row of previousResult?.[field] || []) {
          const id = row.id || row.session_id;
          if (!this.hiddenCredentials.has(row.token_id || row.metadata?.token_id) && open.has(`activity-${id}`) && !updated.some(r=>(r.id || r.session_id) === id)) updated.push({...row,retained_while_open:true});
        }
      }
    } catch (error) { if (request !== this.activityRequest) return; this.activityError = this.requestError(error); }
    this.activityLoading = false;
    this.render(background);
  }
  activityRow(row, opened) {
    const key = `activity-${row.id || row.session_id}`;
    const metadata = row.metadata || {};
    const tid = row.token_id || metadata.token_id;
    const websocketAction = ["websocket_action", "rest_action"].includes(row.kind);
    if (row.kind === "network_notice") return this.noticeRow({...row,id:key}, opened);
    const restRead = row.kind === "rest_request";
    const native = row.kind === "ha_activity";
    const serviceCall = row.kind === "service_call";
    const session = !row.kind && !!row.session_id;
    const names = {baseline_initialized:"Initial inventory recorded",token_baseline:"Existing credential first observed",new_token:"New credential observed",token_updated:"Credential metadata updated",token_removed:"Credential removal observed",new_ip:"New credential address observed",new_client:"New client observed",login_success:"Successful login",login_failure:"Failed login attempt",recognition_changed:"Recognition updated"};
    const serviceNames = {query_audit:"Audit history searched",query_sessions:"Connection history searched",get_inventory:"Credential inventory viewed",scan_now:"Credential inventory refreshed",set_token_label:"Credential nickname changed",recognize_source:"Credential or address recognition changed"};
    const action = `${row.domain || "unknown"}.${row.service || "unknown"}`;
    const title = restRead ? `${row.user_name || "Unknown user"} read ${row.request_label || row.endpoint} (HTTP ${row.http_status})` : native ? `${row.user_name || "Unknown user"}: ${row.name || row.entity_id || "Activity"} ${row.message || (row.state !== undefined ? `changed to ${row.state}` : "event recorded")}` : websocketAction ? `${row.user_name || "Unknown user"} submitted ${action}` : serviceCall ? (row.domain === "ha_security" ? serviceNames[row.service] || `HA Security action: ${friendly(row.service)}` : `Service called: ${action}`) : session ? `WebSocket connection ${friendly(row.state || "state unavailable")}` : row.description || names[row.kind] || `Recorded event: ${friendly(row.kind)}`;
    const label = row.credential_label || row.label || metadata.client_name || metadata.client_id;
    const attribution = restRead ? "Directly linked to the authenticated REST credential. HTTP status describes the response; response contents are not retained." : native ? "History supplied by Home Assistant Activity. User attribution follows HA context; the specific credential is unknown." : websocketAction ? "Directly linked to the authenticated credential when HA created this service command context. Execution outcome is not recorded." : serviceCall ? "Home Assistant attributed this service invocation to the user. The specific credential and connection are unknown. Execution outcome was not recorded." : session ? "This WebSocket connection authenticated with the recorded credential. User service calls are not attributed to this connection." : tid ? "This observation is directly linked to the recorded credential ID. It does not identify every request made with that credential." : "This observation does not identify a specific credential or connection.";
    const fields = [this.field("Recorded at",exact(row.timestamp || row.first_observed_at)),this.field("User",row.user_name || "Unknown user")];
    if (row.source_ip) fields.push(this.field("HTTP source IP (HA resolved)",row.source_ip));
    if (restRead) {
      fields.push(this.field("Credential",label || "Unnamed credential"),this.field("Transport","REST (HTTP)"),this.field("Request",`${row.method} ${row.endpoint}`),this.field("HTTP status",row.http_status),this.field("Target entities",row.entity_ids?.join(", ") || "Not applicable"));
    } else if (native) {
      fields.push(this.field("Entity",row.entity_id || "Not specified"),this.field("Activity",row.message || row.state || "Event recorded"),this.field("Source","Home Assistant Activity / Recorder"),this.field("Specific credential","Unknown"));
    } else if (websocketAction) {
      fields.push(this.field("Action",action),this.field("Credential",label || "Unnamed credential"),this.field("Credential record ID",tid),this.field("Transport",row.transport === "rest" ? "REST (HTTP)" : "WebSocket"),...(row.session_id ? [this.field("Connection ID",row.session_id)] : []),this.field("Invocation",row.invocation_observed ? "Service invocation observed" : "Command context observed; invocation not confirmed"),this.field("Target entities",row.entity_ids?.length ? row.entity_ids.join(", ") : "No explicit entity targets recorded"),this.field("Execution outcome","Not recorded"));
    } else if (serviceCall) {
      fields.push(this.field("Action",action),this.field("Target entities",row.entity_ids?.length ? row.entity_ids.join(", ") : "No entity targets recorded"),this.field("Specific credential","Unknown"),this.field("Execution outcome","Not recorded"));
    } else {
      if (tid) fields.push(this.field("Credential",label || "Unnamed credential"),this.field("Credential record ID",tid));
      if (session) fields.push(this.field("Connection ID",row.session_id),this.field("State",friendly(row.state)),this.field("Connected at",exact(row.connected_at)),this.field("Last incoming command",exact(row.last_seen_at)),this.field("Observation ended",exact(row.ended_at || row.closed_at)));
      if (metadata.last_used_at) fields.push(this.field("Last recorded token use",exact(metadata.last_used_at)));
      if (metadata.last_used_ip || row.source_ip) fields.push(this.field("Recorded address",row.source_ip || metadata.last_used_ip));
      if (row.value) fields.push(this.field("Observed value",row.value));
      if (row.security_reasons?.length) fields.push(this.field("Assessment reasons",row.security_reasons.join("; ")));
      if (row.recognized !== undefined) fields.push(this.field("Recognition",row.recognized ? "Recognized" : "Recognition removed"));
    }
    return `<details data-id="${esc(key)}" ${opened.has(key) ? "open" : ""}><summary><div><b>${esc(title)}</b><small>${esc([row.user_name || "Unknown user",label,exact(row.timestamp || row.first_observed_at)].filter(Boolean).join(" · "))}</small></div></summary><div class="detail"><p>${esc(attribution)}</p>${row.retained_while_open ? "<p>This record left the current result page. Its last loaded details remain while open.</p>" : ""}<dl>${fields.join("")}</dl><details data-id="${esc(key)}-raw" ${opened.has(`${key}-raw`) ? "open" : ""}><summary>Technical details (structured result)</summary><pre>${esc(JSON.stringify(row,null,2))}</pre></details>${websocketAction && row.context_id ? `<button data-native-context="${esc(row.context_id)}" data-action-time="${esc(row.timestamp)}">Related HA activity</button>` : ""}${tid ? `<button data-related="${esc(tid)}" data-owner="${esc(row.user_id || "")}" data-session="${esc(row.session_id || "")}">View related activity</button>` : ""}</div></details>`;
  }
  positionCredentialMenu() {
    const dropdown = this.shadowRoot.querySelector('[data-id="credential-filter"]');
    if (!dropdown?.open) return;
    const summary = dropdown.querySelector('summary');
    const menu = dropdown.querySelector('[role="group"]');
    const rect = summary?.getBoundingClientRect?.();
    if (!rect || !menu || !window.innerWidth) return;
    const width = Math.min(560, window.innerWidth - 32);
    const left = Math.max(16, Math.min(rect.right - width, window.innerWidth - width - 16));
    const below = window.innerHeight - rect.bottom - 24;
    const above = rect.top - 24;
    const upwards = below < 240 && above > below;
    Object.assign(menu.style,{position:'fixed',right:'auto',left:`${left}px`,width:`${width}px`,
      top:upwards ? 'auto' : `${rect.bottom+8}px`, bottom:upwards ? `${window.innerHeight-rect.top+8}px` : 'auto',
      maxHeight:`${Math.max(80,upwards ? above : below)}px`,overflowY:'auto'});
  }
  credentialFilter() {
    const uid = this.related?.user_id || this.activityUser || (this.user !== "all" ? this.user : null);
    const options = this.credentialOptions.filter(row=>!uid || row.user_id === uid);
    const hidden = options.filter(row=>this.hiddenCredentials.has(row.token_id)).length;
    return `<details class="credential-filter" data-id="credential-filter" style="position:relative;display:inline-block;overflow:visible"><summary>Credentials · ${hidden} hidden</summary><div role="group" aria-label="Visible credentials" style="position:absolute;z-index:5;right:0;box-sizing:border-box;width:min(560px,calc(100vw - 48px));max-width:calc(100vw - 48px);background:var(--ha-card-background,var(--card-background-color));border:1px solid var(--divider-color);border-radius:12px;padding:12px;box-shadow:0 4px 16px #0006"><p>Checked credentials are shown. Uncheck a noisy credential to hide its retained activity.</p><button data-show-credentials>Show all credentials</button><div style="max-height:min(400px,60vh);overflow:auto">${options.map(row=>`<label style="display:block;padding:8px" data-key="credential-choice-${esc(row.token_id)}"><input type="checkbox" data-credential-choice="${esc(row.token_id)}" ${this.hiddenCredentials.has(row.token_id) ? "" : "checked"}> ${esc(row.label)} · ${esc(credentialType(row.token_type))}${uid ? "" : ` · ${esc(row.user_name)}`}</label>`).join("") || "No credential inventory loaded for this user."}</div></div></details>`;
  }
  activityPanel(opened) {
    const result = this.activityResult;
    const allRows = result?.records || result?.sessions || [];
    const rows = ["user","context"].includes(this.activityMode) ? allRows : allRows.filter(row=>!this.hiddenCredentials.has(row.token_id || row.metadata?.token_id));
    const next = result?.next_offset ?? ((this.activityOffset || 0) + rows.length < result?.total ? (this.activityOffset || 0) + 50 : null);
    const scope = result?.credential_scope;
    const selected = this.credentialOptions.find(row=>row.token_id === this.related?.token_id);
    const mode = this.activityMode || "actions";
    const coverage = mode === "direct" ? "Credential metadata, network notices and diagnostic log writes." : mode === "user" ? "Home Assistant history for this user. The specific credential is unknown." : mode === "connections" ? "WebSocket connections authenticated with the selected credential." : mode === "context" ? "Home Assistant history linked to the recorded command context." : "Supported REST reads and service commands linked to the authenticated credential. Execution outcomes are not recorded.";
    return `${this.returnView ? `<button data-back-related>Back to ${esc(TAB_NAMES[this.returnView.tab])}</button>` : ""}${this.related ? "<h2>Related activity</h2>" : ""}${this.related?.token_id ? `<p>${esc(selected?.label || this.related.token_id)}</p>` : ""}
      <div class="activity-tools"><label>Show<select data-activity-mode>${[["actions","Credential actions"],["direct","Inventory & diagnostics"],["connections","WebSocket connections"],["user","User activity · HA history"],...(mode === "context" ? [["context","Related HA activity"]] : [])].map(([id,label])=>`<option value="${id}" ${mode === id ? "selected" : ""}>${label}</option>`).join("")}</select></label>
      <form class="activity-search" data-activity-search-form><label>Search activity<input data-activity-search value="${esc(this.activitySearchDraft ?? this.activityQuery ?? "")}" placeholder="Actions, entities or addresses"></label><button type="submit">Search</button></form></div>
      <div class="activity-options"><details class="help" data-id="activity-filters"><summary>Filters${this.since || this.until || (mode === "actions" && this.excludedActions) || this.activityUser || (!["user","context"].includes(mode) && this.hiddenCredentials.size) ? " (active)" : ""}</summary><div class="detail"><div class="identity-filters"><label>User<select data-activity-user ${this.related ? "disabled" : ""}><option value="">All users</option>${this.entities("refresh_tokens").map(a=>`<option value="${esc(a.attributes.user_id)}" ${a.attributes.user_id === (this.related?.user_id || this.activityUser) ? "selected" : ""}>${esc(a.attributes.user_name)}</option>`).join("")}</select></label>${!["user","context"].includes(mode) ? this.credentialFilter() : ""}</div><div class="date-filters"><label>From (local time)<input type="datetime-local" data-date="since" value="${esc(this.since || "")}"></label><label>Through (local time)<input type="datetime-local" data-date="until" value="${esc(this.until || "")}"></label></div>${mode === "actions" ? `<label>Hide actions<input data-exclude-actions value="${esc(this.excludedActions || "")}" placeholder="system_log.write, GET /api/states*"></label><p>Comma-separated patterns; * matches any text. Hidden actions remain in history.</p>` : ""}<button data-clear-activity>Reset filters</button></div></details><button data-refresh-activity ${this.activityLoading ? "disabled" : ""}>Reload activity</button></div>

      ${this.activityError ? `<p role="alert">Could not load activity: ${esc(this.activityError)}</p><button data-refresh-activity>Try again</button>` : `<p role="status">${this.activityLoading ? "Loading activity…" : esc(result?.summary || (result ? `Showing ${rows.length} of ${result.total ?? rows.length} matching retained observations` : "Choose an activity source to load history."))}</p>${result ? `<div class="list" aria-busy="${!!this.activityLoading}">${rows.map(row=>this.activityRow(row,opened)).join("") || `<p class="note">${esc(this.activityEmpty(result))}</p>`}</div><div class="actions">${this.activityOffset > 0 ? `<button data-page="${Math.max(0,this.activityOffset-50)}">Previous</button>` : ""}${next != null ? `<button data-page="${next}">Next</button>` : ""}</div>` : ""}`}
      <details class="help" data-id="activity-coverage"><summary>Coverage and diagnostics</summary><div class="detail"><p>${esc(coverage)}</p><p>Dashboard ${CARD_VERSION} · Backend ${esc(result?.integration_version || (result?.source === "ha_activity" ? "HA native history" : "not reported"))}</p>${scope ? `<p>Credential match: ${scope.known ? "Found" : "Not found"} · ${esc(scope.retained_observations)} retained observations · ${esc(scope.retained_connections)} connections · ${esc(scope.retained_actions)} captured actions/requests (before filters)</p>` : ""}${this.related?.session_id ? `<p>Selected connection: ${esc(this.related.session_id)}. This credential may also have other connections.</p>` : ""}<p>${esc(result?.coverage?.limitations || "Retained observations only; not every API request is covered.")}</p>${result?.source === "ha_activity" ? `<p>History window: ${esc(exact(result.coverage.start_time))} to ${esc(exact(result.coverage.end_time))}</p>` : result?.coverage ? `<p>Retention: ${esc(result.coverage.retention_days)} days · Audit cap: ${esc(result.coverage.audit_limit)} · Oldest retained audit observation: ${esc(exact(result.coverage.oldest_retained_at))}</p>` : ""}${mode === "actions" && result ? `<p>REST reads: ${esc(result.rest_read_status || "not reported")}. REST services: ${esc(result.rest_action_status || "not reported")}. WebSocket actions: ${esc(result.websocket_action_status || "not reported")}.</p><p>${esc(result.rest_action_reason || result.websocket_action_reason || "")}</p>` : ""}${["user","context"].includes(mode) ? "<p>Credential exclusions do not apply to HA user history; the specific credential is unknown.</p>" : ""}</div></details>
      <p class="foot">The first page updates every 30 seconds. Date ranges and later pages stay fixed.</p>`;
  }

  render(background = false) {
    if (!this._hass || this.composing) return;
    const overviewControl = this.shadowRoot.querySelector('[data-id="overview"]');
    if (typeof overviewControl?.open === "boolean") this.overviewOpen = overviewControl.open;
    const activeSearch = this.shadowRoot.activeElement;
    const searchSelection = activeSearch?.matches?.("[data-search]") ? {
      start: activeSearch.selectionStart, end: activeSearch.selectionEnd,
      direction: activeSearch.selectionDirection,
    } : null;
    if (this.renderedTab) {
      this.openRows.set(this.renderedTab, new Set([...this.shadowRoot.querySelectorAll("details[open]")].map(el => el.dataset.id)));
    }
    const opened = this.openRows.get(this.tab) || new Set();
    const accounts = this.entities("refresh_tokens");
    const overview = this.entities("overview")[0];
    const stats = overview?.attributes || {};
    const observing = stats.tracking_status === "observing";
    const riskEntities = this.entities("security_status");
    const loginOverview = this.entities("global_successful_logins_24h")[0];
    const loginStats = loginOverview?.attributes || {};
    const sessionEntities = this.entities("active_websocket_connections");
    const credentialEntities = this.entities("recently_used_tokens");
    let rows = [];
    const sources = this.tab === "notices" ? [overview].filter(Boolean) : this.tab === "logins" ? (this.user === "all" ? [loginOverview].filter(Boolean) : riskEntities.filter(e => e.attributes.user_id === this.user)) : this.tab === "credentials" ? credentialEntities : sessionEntities;
    for (const entity of sources) {
      const attributes = entity.attributes;
      const values = this.tab === "notices" ? attributes.network_notices || [] : this.tab === "logins" ? attributes.login_events || [] : this.tab === "credentials" ? attributes.connections || [] : this.tab === "history" ? attributes.session_history || [] : attributes.active_connections || [];
      rows.push(...values.map(row => ({...row, user_id: row.user_id || attributes.user_id, user_name: accounts.find(a => a.attributes.user_id === (row.user_id || attributes.user_id))?.attributes.user_name || "Unknown user", entity_id: entity.entity_id})));
    }
    if (this.tab === "activity") rows = [];
    rows = rows.filter(row => (this.user === "all" || row.user_id === this.user) &&
      (!this.query || JSON.stringify(row).toLowerCase().includes(this.query.toLowerCase())) &&
      (this.filter === "all" || (this.tab === "notices" ? (this.filter === "new_network" ? row.unfamiliar_network : this.filter === "network_change" ? row.network_changed : row.country_changed) : this.filter === "changes" ? row.new_ip || row.new_credential || row.ip_changed : row.state === this.filter || row.activity === this.filter || row.security_level === this.filter || row.kind === this.filter)));
    const activityTime = row => this.tab === "credentials" ? row.last_observed_use_at || row.last_used_at || "" : row.timestamp || row.first_observed_at || row.created_at || "";
    rows.sort((a,b) => String(activityTime(b)).localeCompare(String(activityTime(a))));
    if (background && this.renderedTab === this.tab && this.tab !== "activity") {
      for (const previous of this.displayedRows || []) {
        const id = previous.session_id || previous.id || previous.token_id;
        if (!opened.has(id) || rows.some(r=>(r.session_id || r.id || r.token_id) === id)) continue;
        const ended = this.tab === "live" ? sessionEntities.flatMap(e=>e.attributes.session_history || []).find(r=>r.session_id === previous.session_id) : null;
        rows.push({...previous,...ended,...(this.tab === "live" ? {state:ended?.state || "no_longer_observed"} : {}),retained_while_open:true});
      }
    }
    this.displayedRows = rows;
    const rowType = this.tab === "notices" ? "network notice" : this.tab === "logins" ? "login event" : this.tab === "credentials" ? "credential" : "connection";
    const count = value => value === null || value === undefined ? "—" : esc(value);
    const markup = `<style>
      :host{display:block}*{box-sizing:border-box}[hidden]{display:none!important}
      ha-card{display:block;overflow:visible;background:var(--ha-card-background,var(--card-background-color));border-radius:16px}
      .shell{padding:24px;color:var(--primary-text-color);font:14px/1.5 var(--paper-font-body1_-_font-family,system-ui)}
      header{display:flex;justify-content:space-between;gap:16px;align-items:start}header>div{min-width:0;max-width:100%}h1{overflow-wrap:anywhere;font-size:24px;line-height:1.2;margin:0 0 6px}h2{font-size:18px;margin:20px 0 10px}
      p{margin:6px 0;color:var(--secondary-text-color);max-width:80ch}.header-actions{display:flex;flex-wrap:wrap;align-items:center;gap:10px}.freshness{font-size:13px}
      button,input,select{font:inherit;color:var(--primary-text-color);background:var(--card-background-color);border:1px solid var(--divider-color);border-radius:8px;padding:10px 12px;min-height:44px;max-width:100%}
      button,select,summary{cursor:pointer}button:hover,summary:hover{background:var(--secondary-background-color)}button.active{border-color:var(--primary-color);font-weight:600;background:var(--secondary-background-color)}button:disabled{cursor:wait;opacity:.65}
      :is(button,input,select,summary,[role="tabpanel"]):focus-visible{outline:2px solid var(--primary-text-color);outline-offset:3px}input{min-width:0;width:100%;caret-color:var(--primary-color)}input[type="checkbox"]{width:20px;height:20px;min-height:20px;vertical-align:middle;accent-color:var(--primary-color)}.credential-filter label[data-key]{min-height:44px}select{width:100%;min-width:0}label{display:grid;gap:5px;min-width:0;font-size:13px}
      ::selection{background:var(--secondary-background-color);color:var(--primary-text-color)}
      .status-strip{display:flex;align-items:center;flex-wrap:wrap;gap:10px 20px;margin:16px 0;font-size:13px}.badge{display:inline-block;font-size:13px;padding:4px 9px;border-radius:16px;background:var(--secondary-background-color);white-space:nowrap}
      .review{--status-color:var(--warning-color,#b26a00)}.likely_issue{--status-color:var(--error-color,#db4437)}.normal,.good{--status-color:var(--success-color,#388e3c)}.badge:is(.review,.likely_issue,.normal,.good){color:var(--primary-text-color);border:1px solid var(--status-color)}
      .tabs{display:flex;flex-wrap:wrap;gap:8px;margin:16px 0}.tabs button{flex:1 1 140px;font-weight:600;line-height:1.3}
      details{border:1px solid var(--divider-color);border-radius:10px;overflow:visible}summary{padding:14px;min-height:44px;display:grid;grid-template-columns:minmax(0,1fr) auto;gap:10px;align-items:center;list-style:none}summary::-webkit-details-marker{display:none}summary b{font-size:15px;overflow-wrap:anywhere}summary small{display:block;overflow-wrap:anywhere;color:var(--secondary-text-color);font-size:13px;margin-top:4px}summary .right{text-align:right;font-size:13px}
      .overview,.help{margin:12px 0}.overview>summary,.help>summary{display:flex;justify-content:space-between;font-size:14px}.overview>summary::after,.help>summary::after{content:"+";font-size:18px}.overview[open]>summary::after,.help[open]>summary::after{content:"−"}
      .detail{border-top:1px solid var(--divider-color);padding:16px}.detail dl{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px 20px;margin:0 0 16px}dt{font-size:13px;color:var(--secondary-text-color);margin-bottom:3px}dd{margin:0;font-size:14px;overflow-wrap:anywhere}
      .stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:16px;margin:4px 0 20px}.stat strong{display:block;font-size:22px;font-variant-numeric:tabular-nums}.stat span{font-size:13px;color:var(--secondary-text-color)}
      .users{display:flex;gap:10px;overflow-x:auto;padding:2px 0 10px}.account{display:flex;flex-direction:column;align-items:flex-start;justify-content:flex-start;min-width:155px;text-align:left;padding:12px}.account b{margin-bottom:6px}.account small{display:block;color:var(--secondary-text-color);margin-top:5px}.websocket-count{margin-top:6px}.llt-usage{display:block;margin-top:6px;font-size:13px}.llt-window{font-size:13px;color:var(--secondary-text-color)}
      .controls{display:grid;grid-template-columns:minmax(0,2fr) minmax(0,1fr) minmax(0,1fr) auto;gap:10px;align-items:end;margin:16px 0}.list{display:grid;gap:10px;margin-top:12px}.list>details>summary{position:relative;padding-right:32px}.list>details>summary::after{content:"";position:absolute;right:14px;top:20px;width:6px;height:6px;border-right:1.5px solid currentColor;border-bottom:1.5px solid currentColor;transform:rotate(45deg)}.list>details[open]>summary::after{transform:rotate(225deg)}.markers{font-size:13px;color:var(--secondary-text-color);margin-top:6px}.empty{padding:24px;text-align:center;border:1px dashed var(--divider-color);border-radius:10px}.empty p{margin:6px auto}
      .actions,.identity-filters,.date-filters{display:flex;gap:10px;align-items:end;flex-wrap:wrap;margin:12px 0}.identity-filters>label,.date-filters>label{flex:1 1 180px}.activity-tools{display:grid;grid-template-columns:minmax(180px,1fr) minmax(0,3fr);align-items:end;gap:12px;margin:16px 0}.activity-options{display:flex;align-items:start;gap:10px;margin:12px 0}.activity-options>.help{flex:1;margin:0}.activity-search{display:grid;grid-template-columns:minmax(0,1fr) auto;align-items:end;gap:10px;margin:0}
      .credential-filter{position:relative}.credential-filter>summary{padding:10px 12px;white-space:nowrap}.credential-filter>summary::after{content:"▾"}.credential-filter[open]>summary::after{content:"▴"}
      .note{padding:12px;background:var(--secondary-background-color);border-radius:8px;margin:12px 0}.foot{margin-top:18px;font-size:13px}.timeline{padding-left:12px;margin:12px 0;border-left:1px solid var(--divider-color)}.timeline p{margin:12px 0}pre{white-space:pre-wrap;overflow-wrap:anywhere;font-size:13px}
      @media(max-width:600px){.shell{padding:16px}header{flex-direction:column;gap:8px}h1{font-size:22px}.header-actions{width:100%;justify-content:space-between}.status-strip{gap:6px 12px;margin:12px 0}.tabs{gap:6px;margin:12px 0}.tabs button{flex-basis:calc(50% - 6px);font-size:14px;padding:10px 6px}.controls{grid-template-columns:repeat(2,minmax(0,1fr))}.controls>label:first-child{grid-column:1/-1}.controls>button{grid-column:1/-1}.detail dl{grid-template-columns:minmax(0,1fr)}.stats{grid-template-columns:repeat(2,minmax(0,1fr))}.list summary{grid-template-columns:minmax(0,1fr)}summary .right{text-align:left;display:flex;align-items:center;flex-wrap:wrap;gap:8px}.network-notice>summary>.badge{justify-self:start}.date-filters>label{flex-basis:100%}.activity-tools{grid-template-columns:minmax(0,1fr)}}
    </style><ha-card><div class="shell">
      <header><div><h1>${esc(this.config?.title || "Security centre")}</h1><p class="freshness">Inventory scanned ${esc(ago(stats.last_successful_scan))}</p></div><div class="header-actions"><button data-refresh-dashboard ${this.scanLoading ? "disabled" : ""}>${this.scanLoading ? "Scanning…" : "Scan now"}</button><span role="status">${esc(this.scanMessage || "")}</span></div></header>
      ${this.scanError ? `<p role="alert">${esc(this.scanError)}</p>` : ""}
      <div class="status-strip"><span>Login assessment: <span class="badge ${esc(stats.login_tracking_status === "observing" ? loginStats.security_status : "unknown")}">${esc(stats.login_tracking_status === "observing" ? friendly(loginStats.security_status) : "Unavailable")}</span></span><span>${observing ? `${count(stats.connected_websockets)} open WebSocket connections` : `WebSockets: ${esc(friendly(stats.tracking_status || "unavailable"))}`}</span></div>
      ${stats.login_tracking_status === "observing" && ["review","likely_issue"].includes(loginStats.security_status) ? `<p class="note" role="status">${esc((loginStats.security_reasons || []).join("; ") || "Open Login activity for the observed assessment.")}</p>` : ""}
      <details class="overview" data-id="overview" ${this.overviewOpen ? "open" : ""}><summary>Overview</summary><div class="detail"><div class="stats"><div class="stat"><strong>${count(stats.connected_websockets)}</strong><span>Observed open connections</span></div><div class="stat"><strong>${count(stats.recently_observed_users)}</strong><span>Recently observed users</span></div><div class="stat"><strong>${count(stats.retained_sessions)}</strong><span>Retained ended sessions</span></div><div class="stat"><strong>${count(stats.new_observations)}</strong><span>Changes in retained audit</span></div></div><h2>Users <small>· select to filter</small></h2><div class="users"><button class="account ${this.user === "all" ? "active" : ""}" data-user="all"><b>All users</b><small>${accounts.length} discovered accounts</small></button>${accounts.map(account => {
        const a = account.attributes;
        const risk = riskEntities.find(s => s.attributes.user_id === a.user_id);
        const sessions = sessionEntities.find(s => s.attributes.user_id === a.user_id);
        return `<button class="account ${this.user === a.user_id ? "active" : ""}" data-user="${esc(a.user_id)}"><b>${esc(a.user_name)}</b><span class="badge ${esc(risk?.state || "unknown")}">${esc(friendly(risk?.state === "unavailable" ? "unknown" : risk?.state))}</span><span class="websocket-count">${sessions?.state === "unavailable" || !observing ? "—" : esc(sessions?.state ?? "—")} WebSocket connections</span><span class="llt-usage" title="Distinct long-lived credentials with directly observed REST reads or REST/WebSocket service commands in this window. Retained observations only; not open connections."><strong>${a.recent_llt_token_count == null ? "—" : esc(a.recent_llt_token_count)}</strong> recent LLT tokens <span class="llt-window">· last ${esc(a.recent_window_minutes ?? 15)} min</span></span><small>${a.recently_observed ? "Recently observed" : "No recent activity"}${a.system_generated ? " · System" : ""}${a.is_active === false ? " · Disabled account" : ""}</small></button>`;
      }).join("")}</div><p class="freshness">${stats.login_tracking_status === "observing" ? `Logins (24h): ${count(loginStats.successful_logins_24h)} successful, ${count(loginStats.failed_login_attempts_24h)} failed. Token refreshes excluded.` : `Logins (24h): unavailable. Enable Observe login outcomes. ${esc(stats.login_tracking_reason || "")}`}</p></div></details>
      <div class="tabs" role="tablist" aria-label="Security views">${Object.entries(TAB_NAMES).map(([id,label]) => `<button id="tab-${id}" role="tab" aria-selected="${this.tab === id}" aria-controls="panel-${id}" tabindex="${this.tab === id ? "0" : "-1"}" class="${this.tab === id ? "active" : ""}" data-tab="${id}">${label}${id === "notices" && stats.network_notices_total ? ` (${esc(stats.network_notices_total)})` : ""}</button>`).join("")}</div>
      <section id="panel-${this.tab}" role="tabpanel" aria-labelledby="tab-${this.tab}" tabindex="0">
      ${this.tab !== "activity" ? `<div class="controls"><label>Search<input data-search aria-label="Search current view" placeholder="Client, IP, hostname or organisation" value="${esc(this.query)}"></label><label>User<select data-select-user><option value="all">All users</option>${accounts.map(a => `<option value="${esc(a.attributes.user_id)}" ${this.user === a.attributes.user_id ? "selected" : ""}>${esc(a.attributes.user_name)}</option>`).join("")}</select></label><label>${this.tab === "notices" ? "Notice type" : "Status"}<select data-filter><option value="all">${this.tab === "notices" ? "All notice types" : "All statuses"}</option>${(this.tab === "notices" ? ["new_network","network_change","country_change"] : this.tab === "logins" ? ["login_success","login_failure","normal","review","likely_issue"] : this.tab === "credentials" ? ["recently_used","outside_window","removed","expired","changes"] : this.tab === "history" ? ["closed","interrupted"] : ["connected"]).map(value=>`<option value="${value}" ${this.filter === value ? "selected" : ""}>${esc(friendly(value))}</option>`).join("")}</select></label><button data-clear-filters ${!this.query && this.user === "all" && this.filter === "all" ? "hidden" : ""}>Reset filters</button></div>` : ""}

      ${this.tab === "notices" ? `<p class="note">${stats.network_notice_status === "disabled" ? "Enable Public-IP enrichment in HA Security options to track network changes. " : stats.network_notice_status ? "" : "Network notices require the matching integration update. "}${stats.network_details_enabled === false ? "Enable Expose IP/client details to display notices. " : ""}ISP and country changes for each credential. These notices do not change security flags.</p>` : ""}
      ${this.tab === "activity" ? this.activityPanel(opened) : ""}
      <p ${this.tab === "activity" ? "hidden" : ""}>${rows.length} ${rowType}${rows.length === 1 ? "" : "s"} · Expand a row for details</p><div class="list" ${this.tab === "activity" ? "hidden" : ""}>${rows.map(row => this.tab === "notices" ? this.noticeRow(row, opened) : this.tab === "logins" ? this.loginRow(row, opened) : this.row(row, credentialEntities, opened)).join("") || `<div class="empty"><b>${this.query || this.filter !== "all" || this.user !== "all" ? "No matching results" : this.tab === "live" ? "No open connections observed" : this.tab === "notices" ? "No network notices to show" : "No retained records yet"}</b><p>${this.tab === "live" ? "Reconnect a browser/app after enabling tracking to observe its full lifecycle." : this.tab === "notices" ? "The first resolved network establishes a baseline. Later changes appear after a scan and successful IP lookup." : "History begins with observations made by this integration."}</p></div>`}</div>
      </section>${Object.keys(TAB_NAMES).filter(id=>id !== this.tab).map(id=>`<section id="panel-${id}" role="tabpanel" aria-labelledby="tab-${id}" hidden></section>`).join("")}
<p class="foot">Dashboard ${CARD_VERSION} · IP locations are approximate.</p>
      ${sources.some(s => s.attributes.sessions_truncated || s.attributes.connections_truncated || s.attributes.login_events_truncated || s.attributes.network_notices_truncated) ? '<p class="note">This list shows up to 100 retained records per source. Use HA Security: Search sessions or Search audit for additional retained history.</p>' : ""}
    </div></ha-card>`;
    const doc = this.ownerDocument;
    if (this.rendered && this.renderedTab === this.tab && doc) {
      const template = doc.createElement("template"); template.innerHTML = markup;
      const anchor = this.shadowRoot.querySelector(".list details[open]") || this.shadowRoot.querySelector("details[open]");
      const top = anchor?.getBoundingClientRect?.().top;
      let scrollParent = anchor;
      while (scrollParent && !(scrollParent.scrollHeight > scrollParent.clientHeight)) scrollParent = scrollParent.parentElement || scrollParent.getRootNode?.().host;
      scrollParent ||= doc.scrollingElement;
      // The shadow root itself has no attributes; reconcile its stable top-level nodes.
      const old = [...this.shadowRoot.childNodes];
      [...template.content.childNodes].forEach((node,index)=>old[index] ? patchDOM(old[index],node,activeSearch) : this.shadowRoot.appendChild(node.cloneNode(true)));
      old.slice(template.content.childNodes.length).forEach(node=>node.remove());
      if (anchor?.isConnected && scrollParent && Number.isFinite(top)) scrollParent.scrollTop += anchor.getBoundingClientRect().top - top;
    } else this.shadowRoot.innerHTML = markup;
    this.rendered = true;
    this.renderedTab = this.tab;
    this.shadowRoot.querySelectorAll("[data-refresh-dashboard]").forEach(el => el.onclick = () => this.scanNow());
    this.shadowRoot.querySelectorAll(".tabs [data-tab]").forEach(el => {
      el.onclick = () => this.selectTab(el.dataset.tab, true);
      el.onkeydown = event => {
        const ids = Object.keys(TAB_NAMES), index = ids.indexOf(el.dataset.tab);
        let next;
        if (event.key === "ArrowRight") next = ids[(index+1)%ids.length];
        if (event.key === "ArrowLeft") next = ids[(index+ids.length-1)%ids.length];
        if (event.key === "Home") next = ids[0];
        if (event.key === "End") next = ids.at(-1);
        if (next) { event.preventDefault(); this.selectTab(next, true); }
      };
    });
    this.shadowRoot.querySelectorAll("[data-user]").forEach(el => el.onclick = () => {this.user = el.dataset.user; if (this.tab === "activity") {this.related=null; this.returnView=null; this.activityUser=this.user === "all" ? "" : this.user; this.loadActivity(0);} else this.render();});
    const userSelect = this.shadowRoot.querySelector("[data-select-user]");
    if (userSelect) {
      userSelect.onchange = event => {this.user = event.target.value; this.render();};
      if (userSelect !== activeSearch && userSelect.value !== this.user) userSelect.value = this.user;
    }
    const filterSelect = this.shadowRoot.querySelector("[data-filter]");
    if (filterSelect) filterSelect.onchange = event => {this.filter = event.target.value; this.render();};
    const search = this.shadowRoot.querySelector("[data-search]");
    if (search) {
      search.oninput = event => {this.query = event.target.value; this.render();};
      search.oncompositionstart = () => {this.composing = true;};
      search.oncompositionend = event => {this.composing = false; this.query = event.target.value; this.render();};
      if (searchSelection) { search.focus({preventScroll: true}); search.setSelectionRange(searchSelection.start, searchSelection.end, searchSelection.direction); }
    }
    this.shadowRoot.querySelectorAll("[data-clear-filters]").forEach(el=>el.onclick=()=>{this.query="";this.user="all";this.filter="all";this.render();});
    this.shadowRoot.querySelectorAll("[data-back-related]").forEach(el=>el.onclick=()=>{
      const previous = this.returnView;
      if (!previous) return;
      this.activityRequest = (this.activityRequest || 0) + 1; this.activityLoading = false;
      Object.assign(this,previous); this.returnView = null; this.related = null; this.render();
      this.shadowRoot.querySelector('.list details[open]>summary')?.focus?.();
    });
    this.shadowRoot.querySelectorAll("[data-activity-search]").forEach(el=>el.oninput=()=>{this.activitySearchDraft=el.value;});
    this.shadowRoot.querySelectorAll("[data-activity-search-form]").forEach(el=>el.onsubmit=event=>{
      event.preventDefault(); this.activityQuery=(this.activitySearchDraft || "").trim(); this.loadActivity(0);
    });
    this.shadowRoot.querySelectorAll("[data-clear-activity]").forEach(el=>el.onclick=()=>{
      this.activityQuery=""; this.activitySearchDraft=""; this.since=""; this.until=""; this.excludedActions="";
      this.hiddenCredentials.clear(); this.activityUser="";
      if (!this.related) this.user="all";
      try { localStorage.setItem("ha-security-hidden-credentials","[]"); localStorage.setItem("ha-security-excluded-actions",""); } catch {}
      this.loadActivity(0);
    });
    this.shadowRoot.querySelectorAll("[data-related]").forEach(el => el.onclick = () => {this.openRelated(el.dataset);});
    this.shadowRoot.querySelectorAll("[data-native-context]").forEach(el => el.onclick = () => {this.nativeContext={id:el.dataset.nativeContext,timestamp:el.dataset.actionTime}; this.activityMode="context"; this.loadActivity(0);});
    this.shadowRoot.querySelectorAll("[data-refresh-activity]").forEach(el => el.onclick = () => this.loadActivity(this.activityOffset || 0));
    this.shadowRoot.querySelectorAll("[data-exclude-actions]").forEach(el => el.onchange = () => {this.excludedActions=el.value; try {localStorage.setItem("ha-security-excluded-actions",el.value);} catch {} this.loadActivity(0);});
    const saveHidden = () => {try {localStorage.setItem("ha-security-hidden-credentials",JSON.stringify([...this.hiddenCredentials]));} catch {} this.render(); this.loadActivity(0);};
    this.shadowRoot.querySelectorAll("[data-credential-choice]").forEach(el=>{
      el.checked = !this.hiddenCredentials.has(el.dataset.credentialChoice);
      el.onchange=()=>{if(el.checked)this.hiddenCredentials.delete(el.dataset.credentialChoice);else this.hiddenCredentials.add(el.dataset.credentialChoice);saveHidden();};
    });
    const credentialDropdown = this.shadowRoot.querySelector('[data-id="credential-filter"]');
    if (credentialDropdown) credentialDropdown.ontoggle = () => this.positionCredentialMenu();
    this.positionCredentialMenu();
    this.shadowRoot.querySelectorAll("[data-show-credentials]").forEach(el=>el.onclick=()=>{this.hiddenCredentials.clear();saveHidden();});
    this.shadowRoot.querySelectorAll("[data-activity-mode]").forEach(el => el.onchange = () => {this.activityMode=el.value; this.loadActivity(0);});
    this.shadowRoot.querySelectorAll("[data-page]").forEach(el => el.onclick = () => this.loadActivity(Number(el.dataset.page)));
    this.shadowRoot.querySelectorAll("[data-date]").forEach(el => el.onchange = () => {this[el.dataset.date]=el.value; this.loadActivity(0);});
    this.shadowRoot.querySelectorAll("[data-activity-user]").forEach(el => el.onchange = () => {this.activityUser=el.value; if(!this.related)this.user=el.value || "all"; this.loadActivity(0);});
    this.shadowRoot.querySelectorAll("[data-recognize]").forEach(el => el.onclick = async () => {
      try { await this._hass.callWS({type:"call_service",domain:"ha_security",service:"recognize_source",service_data:{user_id:el.dataset.userId,token_id:el.dataset.recognize},return_response:true}); }
      catch (error) { window.alert(`Could not recognize credential: ${error.message || error}`); }
    });
    this.shadowRoot.querySelectorAll("[data-label]").forEach(el => el.onclick = async () => {
      const label = window.prompt("Credential nickname (empty clears it)", el.dataset.current || "");
      if (label === null) return;
      try { await this._hass.callWS({type:"call_service",domain:"ha_security",service:"set_token_label",service_data:{token_id:el.dataset.label,label},return_response:true}); }
      catch (error) { window.alert(`Could not save nickname: ${error.message || error}`); }
    });
  }
  noticeRow(row, opened) {
    const before = row.previous_network || {};
    const after = row.current_network || {};
    const title = [row.network_changed && (row.unfamiliar_network ? "Previously unseen ISP / network" : "ISP / network changed"),row.country_changed && "Country changed"].filter(Boolean).join(" · ") || (row.messages || []).join(" · ") || "Network context changed";
    const network = value => [value.organisation,value.asn].filter(Boolean).join(" · ") || "Unavailable";
    return `<details class="network-notice" data-id="${esc(row.id)}" ${opened.has(row.id) ? "open" : ""}><summary><div><b>${esc(title)}</b><small>${esc(row.user_name)} · ${esc(row.credential_label || "Unnamed credential")} · ${esc(exact(row.timestamp))}</small><small>${esc(network(before))} → ${esc(network(after))}</small></div><span class="badge">Information</span></summary><div class="detail"><dl>${this.field("Credential",row.credential_label)}${this.field("Observed",exact(row.timestamp))}${this.field("Previous ISP / network",network(before))}${this.field("Observed ISP / network",network(after))}${this.field("Previous country",before.country || before.country_code)}${this.field("Observed country",after.country || after.country_code)}${this.field("Previous source IP",before.source_ip)}${this.field("Observed source IP",row.source_ip)}${this.field("Network familiarity",row.network_changed ? row.unfamiliar_network ? "Not previously seen for this credential within retained history" : "Previously seen for this credential" : "No observed ISP change")}${this.field("Evidence",friendly(row.observed_via))}</dl><div class="actions"><button data-related="${esc(row.token_id)}" data-owner="${esc(row.user_id)}">View related activity</button></div></div></details>`;
  }
  loginRow(row, opened) {
    const context = row.ip_context || {};
    return `<details data-id="${esc(row.id)}" ${opened.has(row.id) ? "open" : ""}><summary><div><b>${row.kind === "login_failure" ? "Failed password / MFA attempt" : "Successful login"}</b><small>${esc(row.user_name)} · ${esc(row.source_ip || "IP hidden or unavailable")} · ${esc(exact(row.timestamp))}</small></div><span class="badge ${esc(row.security_level || "unknown")}">${esc(friendly(row.security_level || "unknown"))}</span></summary><div class="detail"><dl>${this.field("Time",exact(row.timestamp))}${this.field("Source IP",row.source_ip)}${this.field("Hostname",context.hostname)}${this.field("Approximate location",[context.city,context.region,context.country].filter(Boolean).join(", "))}${this.field("Organisation / ASN",[context.organisation,context.asn].filter(Boolean).join(" · "))}${this.field("Same-IP preceding failures",String(row.correlated_failure_count ?? "Not linked"))}${this.field("Assessment at login",(row.security_reasons || []).join("; ") || (row.kind === "login_failure" ? "Individual failure; aggregate bursts are assessed separately" : "No additional concern detected within observed coverage"))}${this.field("Attribution",row.attribution || "Successful user's identity confirmed; preceding failed users are unknown")}${this.field("Failure reason",row.failure_reason || "None")}</dl><div class="actions"><button data-related="${esc(row.token_id || "")}" data-owner="${esc(row.user_id || "")}" data-session="${esc(row.session_id || "")}">View related activity</button>${row.token_id && row.user_id ? `<button data-recognize="${esc(row.token_id)}" data-user-id="${esc(row.user_id)}">Recognize credential</button>` : ""}</div></div></details>`;
  }
  row(row, credentialEntities, opened) {
    const context = row.ip_context || {};
    const credentialContext = row.credential_ip_context || {};
    const ip = row.source_ip || row.observed_source_ip || row.last_used_ip;
    const id = row.session_id || row.token_id;
    const status = row.state || row.activity;
    const credential = this.tab === "credentials";
    const history = credentialEntities.find(e => e.attributes.user_id === row.user_id)?.attributes.ip_observations || [];
    return `<details data-id="${esc(id)}" ${opened.has(id) ? "open" : ""}><summary><div><b>${esc(row.label || "Network details hidden")}</b><small>${credential ? esc(credentialType(row.token_type)) + " · " : ""}${esc(row.user_name)} · ${esc(ip || "IP hidden or unavailable")}${context.organisation ? ` · ${esc(context.organisation)}` : ""}</small>${row.new_ip || row.new_credential || row.ip_changed ? `<div class="markers">${[row.new_credential && "New credential",row.new_ip && "New IP",row.recent_ip_change ? "Recent IP change" : row.ip_changed && "IP changed"].filter(Boolean).join(" · ")}</div>` : ""}</div><div class="right">${!credential ? `<span class="badge ${esc(row.security_level || "unknown")}">${esc(friendly(row.security_level))}</span> ` : ""}<span class="badge ${status === "connected" || status === "recently_used" ? "good" : ""}">${esc(friendly(status))}</span><small>${esc(ago(row.last_seen_at || row.last_observed_use_at || row.last_used_at || row.first_observed_at))}</small></div></summary><div class="detail"><dl>
      ${row.retained_while_open ? this.field("Kept open",row.state === "closed" ? "This connection disconnected. Details remain here while you inspect them." : "This record left the current live list. Its last observed details remain while open.") : ""}
      ${!credential ? this.field("Security assessment",(row.security_reasons || []).join("; ") || (row.security_level === "normal" ? "No concern detected within observed coverage." : "No matching login was observed for this connection.")) : ""}
      ${this.field("User",row.user_name)}${this.field("Client / nickname",row.label)}${this.field("Original client",row.client_name || row.client_id)}${this.field(credential ? "Latest observed source IP" : "Connection source IP",ip)}${this.field("Hostname",context.hostname)}${this.field("Organisation / ASN",[context.organisation,context.asn].filter(Boolean).join(" · "))}${this.field("Approximate IP location",[context.city,context.region,context.country].filter(Boolean).join(", "))}${this.field("IP lookup",context.looked_up_at ? `${context.lookup_status} · ${exact(context.looked_up_at)}` : "Not available / not enabled")}
      ${credential ? this.field("IP evidence",row.observed_ip_source === "http_request" ? "HTTP request (HA resolved)" : "HA inventory") + this.field("IP use observed at",exact(row.observed_ip_at)) + this.field("HA inventory IP",row.last_used_ip) : ""}
      ${!credential && row.credential_last_used_ip && row.credential_last_used_ip !== ip ? this.field("Credential last recorded IP",row.credential_last_used_ip) + this.field("Credential IP last used",exact(row.credential_last_used_at)) + this.field("Credential IP observed",exact(row.credential_ip_observed_at)) + this.field("Credential IP hostname",credentialContext.hostname) + this.field("Credential IP organisation / ASN",[credentialContext.organisation,credentialContext.asn].filter(Boolean).join(" · ")) + this.field("Credential IP approximate location",[credentialContext.city,credentialContext.region,credentialContext.country].filter(Boolean).join(", ")) + this.field("Credential IP lookup",credentialContext.looked_up_at ? `${credentialContext.lookup_status} · ${exact(credentialContext.looked_up_at)}` : "Not available / not enabled") + this.field("Address meaning","Connection source is observed on this connection. Credential IP is the same credential's latest recorded use and may belong to another connection. Private IPs have no public geolocation.") : ""}
      ${credential ? this.field("Credential created",exact(row.created_at)) + this.field("HA inventory last use",exact(row.last_used_at)) + this.field("Last observed request / command",exact(row.last_observed_action_at)) + this.field("Credential type",credentialType(row.token_type)) + this.field("Credential expires",expiry(row.expire_at)) + this.field("Issued access-token lifetime",row.access_token_expiration_seconds == null ? "Not available" : `${row.access_token_expiration_seconds} seconds`) + this.field("Use coverage","HA inventory plus supported REST reads and REST/WebSocket service commands; not every API endpoint") : this.field("Connection established",row.connected_at ? exact(row.connected_at) : "Unknown — already connected when first observed") + this.field("Last incoming command",exact(row.last_seen_at))}
      ${this.field("First observed",exact(row.first_observed_at))}${!credential ? this.field("Disconnected",row.closed_at ? exact(row.closed_at) : row.state === "connected" ? "Connection remains open" : "Unknown — monitoring interrupted") + this.field("Observation ended",exact(row.ended_at)) : ""}
      ${this.field(credential ? "Credential record ID" : "Connection ID",id)}${!credential ? this.field("Credential record ID",row.token_id) : ""}
    </dl>${credential ? `<h2>Observed IP history</h2><div class="timeline">${history.filter(r => r.token_id === row.token_id).map(r => `<p><b>${esc(r.last_used_ip)}</b><br>Observed ${esc(exact(r.observed_at))}<br>${r.ip_source === "http_request" ? "HTTP request (HA resolved)" : "HA inventory"}<br>Use recorded ${esc(exact(r.last_used_at))}</p>`).join("") || "No retained IP observations"}</div>` : ""}<div class="actions"><button data-related="${esc(row.token_id || "")}" data-owner="${esc(row.user_id || "")}" data-session="${esc(row.session_id || "")}">View related activity</button>${row.token_id ? `<button data-label="${esc(row.token_id)}" data-current="${esc(row.label || "")}">Rename credential</button>` : ""}</div></div></details>`;
  }
}
customElements.define("ha-security-card", HASecurityCard);
window.customCards = window.customCards || [];
window.customCards.push({type:"ha-security-card",name:"HA Security",description:"Entity-powered session overview, filters and details"});
