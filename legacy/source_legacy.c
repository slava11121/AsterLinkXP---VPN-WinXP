#define UNICODE
#define _UNICODE
#include <winsock2.h>
#include <windows.h>
#include <wininet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define REG L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"
static HWND edit, btn, status, list;
#define MAXS 200
static char *servers[MAXS];
static int nserv;
static HANDLE proc;
static int enabled, ticks;
static DWORD oldEnable;
static WCHAR oldServer[1024], oldOverride[2048];
static int hasServer, hasOverride;

static void urldecode(char *s){
  char *o=s;
  for(;*s;s++){
    unsigned v;
    if(*s=='%'&&s[1]&&s[2]&&sscanf(s+1,"%2x",&v)==1){*o++=(char)v;s+=2;}
    else *o++=*s;
  }
  *o=0;
}
static void param(const char *q,const char *name,const char *def,char *out,int n){
  size_t l=strlen(name);
  snprintf(out,n,"%s",def);
  while(q&&*q){
    const char *e=strchr(q,'&'); size_t len=e?(size_t)(e-q):strlen(q);
    if(len>l&&!strncmp(q,name,l)&&q[l]=='='){
      snprintf(out,n,"%.*s",(int)(len-l-1),q+l+1); urldecode(out); return;
    }
    q=e?e+1:NULL;
  }
}
static void js(FILE *f,const char *s){
  fputc('"',f);
  for(;*s;s++){
    if(*s=='"'||*s=='\\') fputc('\\',f);
    if((unsigned char)*s>=32) fputc(*s,f);
  }
  fputc('"',f);
}
static void field(FILE *f,const char *k,const char *v){fprintf(f,",\"%s\":",k);js(f,v);}

static int make_config(const char *link){
  static char s[4096];
  char id[256],net[32],sec[32],flow[64],enc[512],sni[256],fp[32],v[1024];
  char *at,*q,*h,*colon,*p; int port;
  snprintf(s,sizeof s,"%s",link);
  if(strncmp(s,"vless://",8)) return 0;
  p=strchr(s,'#'); if(p)*p=0;
  q=strchr(s,'?'); if(q)*q++=0;
  at=strchr(s+8,'@'); if(!at) return 0;
  *at=0; h=at+1;
  snprintf(id,sizeof id,"%s",s+8); urldecode(id);
  colon=strrchr(h,':'); if(!colon) return 0;
  *colon=0; port=atoi(colon+1);
  if(*h=='['){h++; p=strchr(h,']'); if(p)*p=0;}
  if(!*h||port<1||port>65535) return 0;
  param(q,"type","tcp",net,sizeof net);
  param(q,"security","none",sec,sizeof sec);
  param(q,"flow","",flow,sizeof flow);
  param(q,"encryption","none",enc,sizeof enc);
  param(q,"sni",h,sni,sizeof sni);
  param(q,"fp","chrome",fp,sizeof fp);
  if(!strcmp(sec,"reality")) strcpy(fp,"chrome"); /* новые серверы принимают только chrome */
  FILE *f=fopen("config.json","w"); if(!f) return 0;
  fprintf(f,"{\"log\":{\"loglevel\":\"warning\"},\"inbounds\":["
    "{\"listen\":\"127.0.0.1\",\"port\":10808,\"protocol\":\"socks\",\"settings\":{\"udp\":true}},"
    "{\"listen\":\"127.0.0.1\",\"port\":10809,\"protocol\":\"http\"}],"
    "\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":");
  js(f,h); fprintf(f,",\"port\":%d,\"users\":[{\"id\":",port); js(f,id);
  field(f,"encryption",enc); if(*flow) field(f,"flow",flow);
  fprintf(f,"}]}]},\"streamSettings\":{\"network\":"); js(f,net); field(f,"security",sec);
  if(!strcmp(sec,"tls")||!strcmp(sec,"reality")){
    fprintf(f,",\"%sSettings\":{\"serverName\":",sec); js(f,sni); field(f,"fingerprint",fp);
    if(!strcmp(sec,"reality")){
      param(q,"pbk","",v,sizeof v); field(f,"publicKey",v);
      param(q,"sid","",v,sizeof v); field(f,"shortId",v);
      param(q,"spx","",v,sizeof v); field(f,"spiderX",v);
    } else {
      param(q,"alpn","",v,sizeof v);
      if(*v){
        fprintf(f,",\"alpn\":[");
        int first=1; for(p=strtok(v,",");p;p=strtok(NULL,",")){if(!first)fputc(',',f); js(f,p); first=0;}
        fputc(']',f);
      }
    }
    fputc('}',f);
  }
  if(!strcmp(net,"ws")||!strcmp(net,"xhttp")){
    fprintf(f,",\"%sSettings\":{\"path\":",net);
    param(q,"path","/",v,sizeof v); js(f,v);
    param(q,"host","",v,sizeof v); field(f,"host",v);
    if(*net=='x'){param(q,"mode","auto",v,sizeof v); field(f,"mode",v);}
    fputc('}',f);
  } else if(!strcmp(net,"grpc")){
    param(q,"serviceName","",v,sizeof v);
    fprintf(f,",\"grpcSettings\":{\"serviceName\":"); js(f,v); fputc('}',f);
  }
  fprintf(f,"}}]}\n"); fclose(f);
  return 1;
}

static void notify(void){InternetSetOptionW(NULL,39,NULL,0);InternetSetOptionW(NULL,37,NULL,0);}
static void setstr(HKEY k,const WCHAR *n,const WCHAR *v){
  RegSetValueExW(k,n,0,REG_SZ,(const BYTE*)v,(wcslen(v)+1)*sizeof(WCHAR));
}
static int getstr(HKEY k,const WCHAR *n,WCHAR *out,DWORD bytes){
  DWORD t; memset(out,0,bytes); bytes-=sizeof(WCHAR);
  return RegQueryValueExW(k,n,0,&t,(BYTE*)out,&bytes)==ERROR_SUCCESS&&t==REG_SZ;
}
static void proxy_on(void){
  HKEY k; DWORD one=1,sz=sizeof(DWORD);
  if(RegOpenKeyExW(HKEY_CURRENT_USER,REG,0,KEY_READ|KEY_WRITE,&k)) return;
  oldEnable=0; RegQueryValueExW(k,L"ProxyEnable",0,0,(BYTE*)&oldEnable,&sz);
  hasServer=getstr(k,L"ProxyServer",oldServer,sizeof oldServer);
  hasOverride=getstr(k,L"ProxyOverride",oldOverride,sizeof oldOverride);
  RegSetValueExW(k,L"ProxyEnable",0,REG_DWORD,(BYTE*)&one,sizeof one);
  setstr(k,L"ProxyServer",L"127.0.0.1:10809");
  setstr(k,L"ProxyOverride",L"<local>");
  RegCloseKey(k); notify(); enabled=1;
}
static void proxy_off(void){
  HKEY k;
  if(!enabled||RegOpenKeyExW(HKEY_CURRENT_USER,REG,0,KEY_WRITE,&k)) return;
  RegSetValueExW(k,L"ProxyEnable",0,REG_DWORD,(BYTE*)&oldEnable,sizeof oldEnable);
  if(hasServer) setstr(k,L"ProxyServer",oldServer); else RegDeleteValueW(k,L"ProxyServer");
  if(hasOverride) setstr(k,L"ProxyOverride",oldOverride); else RegDeleteValueW(k,L"ProxyOverride");
  RegCloseKey(k); notify(); enabled=0;
}
static void stop(HWND w,const WCHAR *msg){
  KillTimer(w,1); proxy_off();
  if(proc){TerminateProcess(proc,0);CloseHandle(proc);proc=NULL;}
  SetWindowTextW(btn,L"Подключить"); SetWindowTextW(status,msg);
}

static HANDLE run_xray(const WCHAR *cfg,const WCHAR *logname){
  SECURITY_ATTRIBUTES sa={sizeof sa,NULL,TRUE};
  HANDLE log=CreateFileW(logname,GENERIC_WRITE,FILE_SHARE_READ,&sa,CREATE_ALWAYS,0,NULL);
  STARTUPINFOW si={sizeof si}; PROCESS_INFORMATION pi; WCHAR cmd[128];
  si.dwFlags=STARTF_USESTDHANDLES; si.hStdOutput=si.hStdError=log;
  wcscpy(cmd,L"xray.exe run -c "); wcscat(cmd,cfg);
  BOOL ok=CreateProcessW(L"xray.exe",cmd,0,0,TRUE,CREATE_NO_WINDOW,0,0,&si,&pi);
  CloseHandle(log);
  if(!ok) return NULL;
  CloseHandle(pi.hThread); return pi.hProcess;
}
static void hwid(char *out){
  FILE *f=fopen("hwid.txt","r");
  if(f){int ok=fscanf(f,"%32s",out)==1; fclose(f); if(ok) return;}
  GUID g; CoCreateGuid(&g); unsigned char *b=(unsigned char*)&g;
  for(int i=0;i<16;i++) sprintf(out+i*2,"%02x",b[i]);
  f=fopen("hwid.txt","w"); if(f){fputs(out,f);fclose(f);}
}
/* HTTPS через xray: локальный порт -> freedom + TLS со своими корневыми сертификатами */
static char *https_get(const char *url,int depth){
  char host[256],id[40]; static char req[4600];
  const char *h=url+8,*path=strchr(h,'/'); int port=443;
  if(strncmp(url,"https://",8)) return NULL;
  snprintf(host,sizeof host,"%.*s",path?(int)(path-h):(int)strlen(h),h);
  if(!path) path="/";
  char *c=strchr(host,':'); if(c){*c=0; port=atoi(c+1);}
  FILE *f=fopen("sub.json","w"); if(!f) return NULL;
  fprintf(f,"{\"inbounds\":[{\"listen\":\"127.0.0.1\",\"port\":10810,\"protocol\":\"dokodemo-door\",\"settings\":{\"address\":");
  js(f,host); fprintf(f,",\"port\":%d,\"network\":\"tcp\"}}],\"outbounds\":[{\"protocol\":\"freedom\",\"streamSettings\":{\"network\":\"tcp\",\"security\":\"tls\",\"tlsSettings\":{\"serverName\":",port);
  js(f,host); fprintf(f,",\"alpn\":[\"http/1.1\"],\"disableSystemRoot\":true,\"certificates\":[{\"usage\":\"verify\",\"certificateFile\":\"cacert.pem\"}]}}}]}\n");
  fclose(f);
  HANDLE p=run_xray(L"sub.json",L"sub.log"); if(!p) return NULL;
  SOCKET sock=INVALID_SOCKET;
  for(int i=0;i<40;i++){
    Sleep(250);
    sock=socket(AF_INET,SOCK_STREAM,0);
    struct sockaddr_in a={0}; a.sin_family=AF_INET; a.sin_port=htons(10810); a.sin_addr.s_addr=inet_addr("127.0.0.1");
    if(!connect(sock,(struct sockaddr*)&a,sizeof a)) break;
    closesocket(sock); sock=INVALID_SOCKET;
  }
  char *buf=NULL; int len=0,cap=0,n;
  if(sock!=INVALID_SOCKET){
    DWORD to=20000; setsockopt(sock,SOL_SOCKET,SO_RCVTIMEO,(char*)&to,sizeof to);
    hwid(id);
    snprintf(req,sizeof req,"GET %s HTTP/1.0\r\nHost: %s\r\nUser-Agent: v2rayN/7.0\r\nx-hwid: %s\r\nx-device-os: Windows\r\nx-ver-os: XP\r\nx-device-model: XPVPN\r\nConnection: close\r\n\r\n",path,host,id);
    send(sock,req,strlen(req),0);
    do{
      if(len+8192>cap){cap+=65536; buf=realloc(buf,cap+1);}
      n=recv(sock,buf+len,8192,0); if(n>0) len+=n;
    }while(n>0&&len<2000000);
    closesocket(sock);
  }
  TerminateProcess(p,0); WaitForSingleObject(p,3000); CloseHandle(p);
  if(!buf) return NULL;
  buf[len]=0;
  char *body=strstr(buf,"\r\n\r\n"), *sp=strchr(buf,' ');
  int code=sp?atoi(sp+1):0;
  if(code>=300&&code<400&&depth<3){
    char *l=strstr(buf,"ocation: ");
    if(l){static char next[2048]; snprintf(next,sizeof next,"%.*s",(int)strcspn(l+9,"\r\n"),l+9); free(buf); return https_get(next,depth+1);}
  }
  if(code!=200||!body){free(buf); return NULL;}
  memmove(buf,body+4,strlen(body+4)+1); return buf;
}
static int b64v(int c){
  if(c>='A'&&c<='Z') return c-'A';
  if(c>='a'&&c<='z') return c-'a'+26;
  if(c>='0'&&c<='9') return c-'0'+52;
  if(c=='+'||c=='-') return 62;
  if(c=='/'||c=='_') return 63;
  return -1;
}
static void b64decode(char *s){
  unsigned acc=0; int bits=0; char *o=s;
  for(char *p=s;*p;p++){
    int v=b64v((unsigned char)*p); if(v<0) continue;
    acc=(acc<<6)|v; bits+=6;
    if(bits>=8){bits-=8; *o++=(char)(acc>>bits);}
  }
  *o=0;
}
static void fill(char *text){
  SendMessageW(list,CB_RESETCONTENT,0,0);
  while(nserv) free(servers[--nserv]);
  for(char *l=strtok(text,"\r\n");l&&nserv<MAXS;l=strtok(NULL,"\r\n")){
    if(strncmp(l,"vless://",8)) continue;
    static char name[1024]; static WCHAR w[1024];
    char *h=strchr(l,'#');
    snprintf(name,sizeof name,"%s",h?h+1:"Сервер"); urldecode(name);
    if(!MultiByteToWideChar(CP_UTF8,0,name,-1,w,1024)) wcscpy(w,L"Сервер");
    WCHAR *o=w; for(WCHAR *p=w;*p;p++) if(*p<0xD800||(*p>0xDFFF&&*p<0x2600)||*p>=0x2E00&&*p<0xFE00) *o++=*p; *o=0;
    servers[nserv++]=strdup(l);
    SendMessageW(list,CB_ADDSTRING,0,(LPARAM)w);
  }
  SendMessageW(list,CB_SETCURSEL,0,0);
}
static int load_sub(HWND w,const char *url){
  SetWindowTextW(status,L"Загружаю подписку..."); UpdateWindow(w);
  char *body=https_get(url,0);
  if(!body){SetWindowTextW(status,L"Отключено");MessageBoxW(w,L"Не удалось скачать подписку. Смотрите sub.log, проверьте дату на компьютере.",L"Ошибка",MB_ICONERROR);return 0;}
  if(!strstr(body,"://")&&body[0]!='['&&body[0]!='{') b64decode(body);
  fill(body); free(body);
  SetWindowTextW(status,L"Отключено");
  if(!nserv){MessageBoxW(w,L"В ответе подписки нет серверов vless://",L"Ошибка",MB_ICONERROR);return 0;}
  FILE *f=fopen("servers.txt","w");
  if(f){for(int i=0;i<nserv;i++)fprintf(f,"%s\n",servers[i]); fclose(f);}
  return 1;
}
static void start(HWND w){
  static char link[4096];
  GetWindowTextA(edit,link,sizeof link);
  char *s=link; while(*s==' ')s++;
  s[strcspn(s," \r\n\t")]=0;
  FILE *f=fopen("link.txt","w"); if(f){fputs(s,f);fclose(f);}
  const char *use=s;
  if(!strncmp(s,"https://",8)){
    if(!nserv&&!load_sub(w,s)) return;
    int i=SendMessageW(list,CB_GETCURSEL,0,0); use=servers[i<0?0:i];
  }
  if(!make_config(use)){MessageBoxW(w,L"Нужна ссылка https:// (подписка) или vless://",L"Ошибка",MB_ICONERROR);return;}
  proc=run_xray(L"config.json",L"xray.log");
  if(!proc){MessageBoxW(w,L"Не удалось запустить xray.exe. Распакуйте весь архив в одну папку.",L"Ошибка",MB_ICONERROR);return;}
  ticks=0;
  SetWindowTextW(btn,L"Отключить"); SetWindowTextW(status,L"Запуск...");
  SetTimer(w,1,1000,NULL);
}
static HWND ctl(HWND w,const WCHAR *cls,const WCHAR *text,DWORD style,int x,int y,int cx,int cy,int id){
  HWND h=CreateWindowExW(0,cls,text,WS_CHILD|WS_VISIBLE|style,x,y,cx,cy,w,(HMENU)(INT_PTR)id,0,0);
  SendMessageW(h,WM_SETFONT,(WPARAM)GetStockObject(DEFAULT_GUI_FONT),1);
  return h;
}
static LRESULT CALLBACK wp(HWND w,UINT m,WPARAM a,LPARAM b){
  switch(m){
  case WM_CREATE:{
    ctl(w,L"STATIC",L"Ссылка подписки или vless://",0,12,10,380,18,0);
    edit=ctl(w,L"EDIT",L"",WS_BORDER|ES_AUTOHSCROLL,12,30,380,22,0);
    SendMessageW(edit,EM_SETLIMITTEXT,4000,0);
    list=ctl(w,L"COMBOBOX",L"",CBS_DROPDOWNLIST|WS_VSCROLL,12,60,380,250,2);
    btn=ctl(w,L"BUTTON",L"Подключить",0,52,94,140,30,1);
    ctl(w,L"BUTTON",L"Обновить список",0,212,94,140,30,3);
    status=ctl(w,L"STATIC",L"Отключено",SS_CENTER,12,134,380,18,0);
    FILE *f=fopen("link.txt","r");
    if(f){static char l[4096]; if(fgets(l,sizeof l,f)) SetWindowTextA(edit,l); fclose(f);}
    f=fopen("servers.txt","rb");
    if(f){static char t[200000]; t[fread(t,1,sizeof t-1,f)]=0; fclose(f); fill(t);}
    return 0;}
  case WM_COMMAND:
    if(LOWORD(a)==1){ if(proc) stop(w,L"Отключено"); else start(w); }
    if(LOWORD(a)==3&&!proc){
      static char u[4096]; GetWindowTextA(edit,u,sizeof u); u[strcspn(u," \r\n\t")]=0;
      if(!strncmp(u,"https://",8)) load_sub(w,u);
    }
    return 0;
  case WM_TIMER:
    if(WaitForSingleObject(proc,0)==WAIT_OBJECT_0) stop(w,L"Ошибка Xray, смотрите xray.log");
    else if(++ticks==2){proxy_on();SetWindowTextW(status,L"Прокси включён: 127.0.0.1:10809");}
    return 0;
  case WM_ENDSESSION: if(a) proxy_off(); return 0;
  case WM_DESTROY: stop(w,L""); PostQuitMessage(0); return 0;
  }
  return DefWindowProcW(w,m,a,b);
}
int WINAPI WinMain(HINSTANCE i,HINSTANCE p,LPSTR c,int show){
  char dir[MAX_PATH]; GetModuleFileNameA(NULL,dir,MAX_PATH);
  char *s=strrchr(dir,'\\'); if(s){*s=0;SetCurrentDirectoryA(dir);}
  WSADATA wd; WSAStartup(MAKEWORD(2,2),&wd);
  CreateMutexW(NULL,TRUE,L"XPVPN_single");
  if(GetLastError()==ERROR_ALREADY_EXISTS) return 0;
  WNDCLASSW wc={0}; wc.lpfnWndProc=wp; wc.hInstance=i; wc.lpszClassName=L"XPVPN";
  wc.hCursor=LoadCursor(0,IDC_ARROW); wc.hbrBackground=(HBRUSH)(COLOR_BTNFACE+1);
  RegisterClassW(&wc);
  HWND w=CreateWindowW(L"XPVPN",L"XP VPN",WS_OVERLAPPED|WS_CAPTION|WS_SYSMENU|WS_MINIMIZEBOX,
    CW_USEDEFAULT,CW_USEDEFAULT,412,196,0,0,i,0);
  ShowWindow(w,show);
  MSG m; while(GetMessageW(&m,0,0,0)>0){if(!IsDialogMessageW(w,&m)){TranslateMessage(&m);DispatchMessageW(&m);}}
  return 0;
}
