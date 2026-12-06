//! Settings rows and editable portal settings. Validation and masking live in portal.ts.
import { type JSX, Text, View, effect, resource, signal } from "nsh";
import { Input, Switch } from "nsh/base";
import { Gateway } from "./api";
import { errorText } from "./format";
import { type AuthProviderDraft, type AuthProviderView, type MailDraft, draftFromView, mailBody, notice, providerBody, safeSecretDisplay } from "./portal";
import { Button, ConfirmButton, StateView } from "./ui";

export function SettingGroup(props:{title:string;detail?:string;children?:JSX.Element}): JSX.Element {
  return <View style={{gap:12}}>
    <View style={{gap:4}}><Text class="text-[13px] text-muted-foreground">{props.title}</Text><If when={props.detail!==undefined}><Text class="text-xs text-muted-foreground">{props.detail}</Text></If></View>
    <View class="bg-background border border-border rounded-md" style={{padding:12,gap:12}}>{props.children}</View>
  </View>;
}
export function SettingRow(props:{label:string;detail?:string;value?:string;children?:JSX.Element}): JSX.Element {
  return <View style={{flexDirection:"row",alignItems:"center",justifyContent:"space-between",gap:16}}>
    <View style={{flex:1,minWidth:0,gap:4}}><Text class="text-[13px] text-foreground">{props.label}</Text><If when={props.detail!==undefined}><Text class="text-xs text-muted-foreground">{props.detail}</Text></If></View>
    <If when={props.value!==undefined} else={props.children}><Text class="text-xs text-muted-foreground" style={{textAlign:"right",maxWidth:"72%"}}>{props.value}</Text></If>
  </View>;
}
export function SettingSwitch(props:{checked:boolean;onChange:(v:boolean)=>void;label:string;id?:string}): JSX.Element {
  return <Switch testID={props.id} accessibilityLabel={props.label} checked={props.checked} onChange={e=>props.onChange(e.checked)} trackClass="rounded-full bg-muted-foreground/40 p-0.5 checked:bg-primary" trackStyle={{width:36,height:20}} thumbClass="rounded-full bg-background checked:translate-x-4" thumbStyle={{width:16,height:16}}/>;
}
function Field(props:{label:string;value:string;onChange:(v:string)=>void;masked?:boolean}):JSX.Element {
  return <SettingRow label={props.label}><Input accessibilityLabel={props.label} class="rounded-md border border-border bg-background text-foreground" style={{width:320,maxWidth:"58%",height:26,paddingHorizontal:10,fontSize:12}} value={props.value} masked={props.masked} onChange={e=>props.onChange(e.value)}/></SettingRow>;
}
const secretStatus=(v:string)=>v?"已配置 (********)":"未配置";
export function MailCard(props:{gateway:Gateway;onMessage:(message:string)=>void}):JSX.Element {
  const view=resource(async()=>props.gateway.portalSettings());
  const draft=signal<MailDraft>({isSmtp:true,mailUrl:"",mailToken:"",mailFrom:"",mailOrigin:"",smtpHost:"",smtpPort:"587",smtpUsername:"",smtpPassword:"",smtpTls:"starttls",smtpFrom:""});
  const error=signal("");
  const success=signal("");
  const busy=signal(false);
  effect(()=>{const loaded=view();if(loaded)draft.set(draftFromView(loaded));});
  const patch=(key:keyof MailDraft,v:string|boolean)=>{success.set("");draft.update(current=>({...current,[key]:v}));};
  const save=async()=>{
    if(busy())return;
    error.set("");
    success.set("");
    let body;
    try {body=mailBody(draft());}catch(cause){error.set(errorText(cause));return;}
    busy.set(true);
    try {draft.set(draftFromView(await props.gateway.savePortalSettings(body)));success.set("保存邮件发送成功");props.onMessage(notice("保存邮件发送"));}
    catch(cause){error.set("邮件设置保存失败");props.onMessage(notice("保存邮件发送","请求失败"));}
    finally{busy.set(false);}
  };
  return <SettingGroup title="邮件服务" detail="写入 Gateway 的 PostgreSQL，保存后立即生效">
    <StateView loading={view.loading()} error={view.error()?"无法读取邮件设置":""}>
      <View style={{gap:10}}>
        <SettingRow label="传输方式"><View style={{flexDirection:"row",gap:8,alignItems:"center"}}><Text class={draft().isSmtp?"text-xs text-muted-foreground":"text-xs text-primary"}>HTTP</Text><SettingSwitch checked={draft().isSmtp} onChange={v=>patch("isSmtp",v)} label="SMTP"/><Text class={draft().isSmtp?"text-xs text-primary":"text-xs text-muted-foreground"}>SMTP</Text></View></SettingRow>
        <If when={!draft().isSmtp}>
          <View style={{gap:10}}><Field label="HTTP URL" value={draft().mailUrl} onChange={v=>patch("mailUrl",v)}/><Field label="HTTP Token（掩码=保持）" value={draft().mailToken} masked onChange={v=>patch("mailToken",v)}/><Field label="发件人" value={draft().mailFrom} onChange={v=>patch("mailFrom",v)}/><Field label="站点 Origin" value={draft().mailOrigin} onChange={v=>patch("mailOrigin",v)}/></View>
        </If>
        <If when={draft().isSmtp}>
          <View style={{gap:10}}><Field label="SMTP 服务器" value={draft().smtpHost} onChange={v=>patch("smtpHost",v)}/><Field label="SMTP 端口" value={draft().smtpPort} onChange={v=>patch("smtpPort",v)}/><Field label="SMTP 用户名" value={draft().smtpUsername} onChange={v=>patch("smtpUsername",v)}/><Field label="SMTP 密码（掩码=保持）" value={draft().smtpPassword} masked onChange={v=>patch("smtpPassword",v)}/><Field label="SMTP 加密" value={draft().smtpTls} onChange={v=>patch("smtpTls",v)}/><Field label="SMTP 发件人" value={draft().smtpFrom} onChange={v=>patch("smtpFrom",v)}/></View>
        </If>
        <SettingRow label="密钥状态" value={`HTTP ${secretStatus(draft().mailToken)} · SMTP ${secretStatus(draft().smtpPassword)}`}/>
        <View style={{flexDirection:"row",justifyContent:"flex-end",gap:8}}><Button label="重新读取" variant="quiet" disabled={busy()} onPress={()=>{error.set("");void view.refetch();}}/><Button label="保存邮件设置" variant="quiet" disabled={busy()} onPress={()=>void save()}/></View>
        <If when={!!error()}><Text class="text-xs text-destructive">{error()}</Text></If>
        <If when={!!success()}><Text class="text-xs text-success">{success()}</Text></If>
      </View>
    </StateView>
  </SettingGroup>;
}
function defaultProviderDraft(provider:AuthProviderView):AuthProviderDraft {
  return {provider:provider.provider,clientId:provider.client_id??"",clientSecret:safeSecretDisplay(provider.client_secret??""),redirectUri:provider.redirect_uri??"",enabled:provider.enabled,extra:provider.extra??{}};
}
export function ProvidersCard(props:{gateway:Gateway;onMessage:(message:string)=>void}):JSX.Element {
  const providers=resource(async()=>props.gateway.portalProviders());
  const drafts=signal<Record<string,AuthProviderDraft>>({});
  const error=signal("");
  const success=signal("");
  const busy=signal("");
  effect(()=>{const rows=providers();if(rows)drafts.set(Object.fromEntries(rows.map(row=>[row.provider,defaultProviderDraft(row)])));});
  const patch=(name:string,key:keyof AuthProviderDraft,value:string|boolean)=>{success.set("");drafts.update(all=>all[name]?{...all,[name]:{...all[name],[key]:value}}:all);};
  const save=async(name:string)=>{
    if(busy())return;
    const draft=drafts()[name];if(!draft)return;
    error.set("");
    success.set("");
    let body;try{body=providerBody(draft);}catch(cause){error.set(errorText(cause));return;}
    busy.set(name);
    try{const saved=await props.gateway.savePortalProvider(name,body);drafts.update(all=>({...all,[name]:defaultProviderDraft(saved)}));success.set("保存第三方登录成功");props.onMessage(notice("保存第三方登录"));}
    catch(cause){error.set("第三方登录保存失败");props.onMessage(notice("保存第三方登录","请求失败"));}
    finally{busy.set("");}
  };
  const remove=async(name:string)=>{
    if(busy())return;busy.set(name);error.set("");
    try{await props.gateway.deletePortalProvider(name);await providers.refetch();props.onMessage("已删除第三方登录");}
    catch(cause){error.set("第三方登录删除失败");}finally{busy.set("");}
  };
  return <SettingGroup title="登录 provider" detail="client_secret 不回显，掩码表示保持原值，留空表示清空">
    <StateView loading={providers.loading()} error={providers.error()?"无法读取第三方登录设置":""} empty={(providers()??[]).length===0} emptyText="Gateway 数据库中没有已配置的第三方登录 provider。">
      <View style={{gap:10}}>
        <Each of={providers()??[]}>{(provider)=>{
          const name=()=>provider().provider;const draft=()=>drafts()[name()];
          return <If when={!!draft()}><View testID={`portal-${name()}`} class="border border-border rounded-md" style={{padding:10,gap:6}}>
            <SettingRow label={`${name()} · 密钥 ${secretStatus(draft()?.clientSecret??"")}`}><View style={{flexDirection:"row",gap:8,alignItems:"center"}}><Text class="text-xs text-muted-foreground">启用</Text><SettingSwitch checked={draft()?.enabled??false} onChange={v=>patch(name(),"enabled",v)} label={`${name()} 启用`}/></View></SettingRow>
            <Field label="client_id" value={draft()?.clientId??""} onChange={v=>patch(name(),"clientId",v)}/>
            <Field label="client_secret" value={draft()?.clientSecret??""} masked onChange={v=>patch(name(),"clientSecret",v)}/>
            <Field label="回调地址" value={draft()?.redirectUri??""} onChange={v=>patch(name(),"redirectUri",v)}/>
            <View style={{flexDirection:"row",justifyContent:"flex-end",gap:8}}><Button label="保存" variant="quiet" disabled={!!busy()} onPress={()=>void save(name())}/><ConfirmButton label="删除" onConfirm={()=>void remove(name())}/></View>
          </View></If>;
        }}</Each>
        <If when={!!error()}><Text class="text-xs text-destructive">{error()}</Text></If>
        <If when={!!success()}><Text class="text-xs text-success">{success()}</Text></If>
      </View>
    </StateView>
  </SettingGroup>;
}
