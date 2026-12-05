/* TTY NODE / ESP32-C6 / single sketch
 * v11 / SDK CA bundle / relay diagnostics / persistent captive detection / always-open recoverable setup / MAC-bound cryptographic identity / open initial setup AP / bounded native TCP setup server / heap-adaptive peers + flash roster / phone-assisted captive portal / Arduino ESP32 core 3.3.x or newer with NAPT, ArduinoJson 7.x, WebSockets by Markus Sattler (Links2004).
 * Select a partition scheme with LittleFS (the data partition may be labeled spiffs).
 * Identity: HMAC-SHA256(private NVS seed, domain || factory eFuse MAC).
 * Upgrade from v5 or earlier rotates the TTY key once.
 * First boot: serial 115200, join TTY-NODE-<12 hex MAC> (always open, including recovery), captive portal or 192.168.4.1.
 * Upstream captive portal: enable temporary phone routing, rejoin setup AP,
 * personally authorize via browser, then verify TTY registration. No auto-accept.
 * Remote: tty.pointblankllc.com, raw 64 hex key, username = nickname, do not save SSH login.
 * TTY relay v1 + Noise NNpsk0 + minimal terminal v1, NOT an SSH server.
 * Chat history persists in two bounded LittleFS files. Active peer roster in /peers.json.
 * Session encryption keys remain RAM-only. No shell, no GPIO or LAN proxy.
 * Serial: p = restart setup AP; s = status; k = show the TTY access key privately.
 * Setup closes on Finish or 5 min after confirmed relay registration/config save.
 * Prototype: compile and validate against hardware and current TTY frontend before deployment.
 */
#include <WiFi.h>
#include <strings.h>
#include <AsyncUDP.h>
#include <esp_heap_caps.h>
#include <stdlib.h>
#include <esp_wifi.h>
#include <esp_mac.h>
#include <esp_netif.h>
#include <esp_crt_bundle.h>
#include <Preferences.h>
#include <LittleFS.h>
#include <WebSocketsClient.h>
#include <ArduinoJson.h>
#include <esp_random.h>
#include <mbedtls/md.h>
#include <mbedtls/sha256.h>
#include <mbedtls/hkdf.h>
#include <mbedtls/gcm.h>
#include <mbedtls/ecdh.h>
#include <mbedtls/ecp.h>
#include <mbedtls/bignum.h>
#include <mbedtls/base64.h>
#include <mbedtls/pkcs5.h>
#include <mbedtls/platform_util.h>
#include <time.h>

struct Peer;
struct Record;

// Explicit declarations for Arduino IDE 1.x and its auto-prototype pass.
// Keep all signatures below the includes and the forward-declared types.
static void wipe(void *p,size_t n);
static int rng(void*,unsigned char *p,size_t n);
static String hex(const uint8_t *p,size_t n);
static String randomHex(size_t n);
static bool hash(const void *p,size_t n,uint8_t out[32]);
static bool hmac(const uint8_t *key,size_t k,const char *s,uint8_t out[32]);
static String b64url(const uint8_t *p,size_t n);
static String digestHex(const String &s);
static bool equal(const uint8_t *a,const uint8_t *b,size_t n);
static bool validId(const char *s);
static bool deriveIdentity();
static bool passwordKey(const char *s,const uint8_t *salt,uint8_t out[32]);
static bool mixHash(uint8_t h[32],const uint8_t *p,size_t n);
static bool hk(const uint8_t ck[32],const uint8_t *p,size_t n,uint8_t *out,size_t count);
static bool gcm(bool enc,const uint8_t *key,uint32_t seq,const uint8_t *aad,size_t al,const uint8_t *in,size_t n,uint8_t *out,uint8_t *tag);
static bool x25519(const uint8_t remote[32],uint8_t pub[32],uint8_t shared[32]);
static bool noise(Peer &p,const uint8_t *msg,uint8_t reply[48]);
static void drop(Peer &p,bool notify=true);
static void clearPeers();
static Peer *allocatePeer();
static void reapPeers();
static void saveRoster();
static Peer *findPeer(const char *id);
static bool wire(Peer &p,const uint8_t *data,size_t n);
static bool secure(Peer &p,uint8_t type,const char *s,size_t n);
static bool output(Peer &p,const char *s);
static bool control(Peer &p,const char *s);
static uint32_t checksum(const Record &r);
static bool persist(const char *s);
static size_t countRecords(const char *path);
static void replayFile(Peer &p,const char *path,size_t from);
static void history(Peer &p);
static void enterRoom(Peer &p);
static void redraw(Peer &p);
static void submit(Peer &p);
static void terminalBytes(Peer &p,const uint8_t *data,size_t n);
static void handleControl(Peer &p,const char *data,size_t n);
static void onFrame(uint8_t *data,size_t n);
static void event(WStype_t t,uint8_t *data,size_t n);
static bool hasIP();
static bool configured();
static String setupURL();
static bool sameSubnet(IPAddress a,IPAddress b,IPAddress mask);
static bool overlaps(IPAddress ap);
static size_t captiveDNSReply(const uint8_t *query,size_t n,const uint8_t ip[4],uint8_t *out,size_t cap);
static void stopDNS();
static void startDNS();
static void stopTunnel();
static void stopNAT();
static bool apDNS(IPAddress resolver);
static void localOnly();
static void logSetup();
static bool fixSubnet();
static bool startPortal(bool keepStation);
static void closePortal();
static void beginJoin();
static void startTunnel();
static bool enablePhoneNAT();
static void probeInternet();
static bool isAPClient();
static bool isSetupClient();
static void noCache();
static bool printable(const String &s);
static bool authorized();
static void accepted();
static void setupHttp();
void setup();
void loop();

static const char HOST[]="tty-relay.pointblankllc.com";
static const char *OLD="/chat.old", *LOG="/chat.log";
static constexpr unsigned PEERS=32, LINE=205, RECORDS=256, REPLAY=32, FRAME=2048;
static constexpr size_t HEAP_RESERVE=48*1024, LARGE_BLOCK_RESERVE=16*1024;
static constexpr uint32_t ROSTER_DELAY=5000;
static constexpr uint32_t ITER=100000, CFG_MAGIC=0x54545931;
// ESP-IDF's built-in trust store (same linker symbols used by esp_crt_bundle_attach).
// No custom PEM, certificate pinning, insecure fallback, or external flash file.
extern const uint8_t ttyCABundleStart[] asm("_binary_x509_crt_bundle_start");
extern const uint8_t ttyCABundleEnd[] asm("_binary_x509_crt_bundle_end");

struct Config { uint32_t magic; char ssid[33], wifi[65]; uint8_t locked, salt[16], verifier[32]; } cfg{};
struct Peer {
  char id[33], name[25], line[LINE+1];
  uint8_t rx[32], tx[32], stage, failures;
  uint32_t ri, ti, last, lastPost, received, joined;
  uint16_t used; bool cr, overflow;
};
struct Record { uint32_t checksum; uint16_t len; char text[250]; };
static_assert(sizeof(Record)==256,"record layout");
Peer *peers[PEERS]{};
static bool rosterDirty=true;
static uint32_t rosterWritten=0;
// Setup-only HTTP/1.x server. No upload, multipart, regex, static files or
// persistent connections. One bounded request at a time; fragmented TCP input
// is consumed incrementally so a slow phone cannot stall the TTY relay loop.
class TinyHttp {
 public:
  enum Method : uint8_t { GET, POST };
  using Handler = void (*)();
  explicit TinyHttp(uint16_t port): server(port) {}
  void on(const char *path, Method method, Handler fn) {
    if (routeCount < sizeof(routes)/sizeof(routes[0]))
      routes[routeCount++] = {path, method, fn};
  }
  void onNotFound(Handler fn) { fallback = fn; }
  void begin() { server.begin(); server.setNoDelay(true); }
  void stop() { reset(); server.end(); }
  WiFiClient &client() { return socket; }
  String hostHeader() const { return String(host); }
  void sendHeader(const char *name, const String &value, bool first=false) {
    (void)first; extra += name; extra += ": "; extra += value; extra += "\r\n";
  }
  void send(int code, const char *type="text/plain", const String &body=String()) {
    respond(code,type,body.c_str(),body.length());
  }
  void send_P(int code, const char *type, const char *body) {
    // ESP32-C6 flash is memory mapped.
    respond(code,type,body,strlen(body));
  }
  String arg(const char *name) const {
    // The form is validated and decoded in-place before dispatch.
    for (size_t i=0;i<formUsed;) {
      const char *key=form+i; i+=strlen(key)+1;
      const char *value=form+i; i+=strlen(value)+1;
      if (!strcmp(name,key)) return String(value);
    }
    return String();
  }
  void handleClient() {
    if (!active) {
      socket=server.accept();
      if (!socket) return;
      active=true; started=millis();
    }
    if (millis()-started>=2000 || (!socket.connected() && !socket.available())) {
      reset(); return;
    }
    // Bound input processing per loop; no readStringUntil or blocking read.
    for (unsigned budget=256; active && budget && socket.available(); --budget) {
      int c=socket.read(); if(c<0) break;
      if (phase==2) {
        if (!c) { fail(400); return; }
        form[formUsed++]=(char)c;
        if(formUsed==bodyLen) {
          form[formUsed]=0;
          if(!decodeForm()) { fail(400); return; }
          dispatch();
        }
        continue;
      }
      if (++headerBytes>4096) { fail(431); return; }
      if (cr) {
        if(c!='\n') { fail(400); return; }
        cr=false; line[lineUsed]=0;
        if (phase==0) {
          if(!requestLine()) { fail(400); return; }
          phase=1;
        } else if(lineUsed) {
          if(!headerLine()) { fail(400); return; }
        } else {
          if (!host[0] && http11) { fail(400); return; }
          if(method==POST) {
            if(!hasLength || !formType || !bodyLen) { fail(400); return; }
            phase=2;
          } else {
            if(bodyLen) { fail(400); return; }
            dispatch();
          }
        }
        lineUsed=0;
      } else if (c=='\r') cr=true;
      else if(c=='\n'||c==0||(c<32&&c!='\t')||c==127) { fail(400); return; }
      else {
        if(lineUsed>=sizeof(line)-1) { fail(431); return; }
        line[lineUsed++]=(char)c;
      }
    }
  }
 private:
  struct Route { const char *path; Method method; Handler fn; };
  WiFiServer server;
  WiFiClient socket;
  Route routes[8]{};
  Handler fallback=nullptr;
  size_t routeCount=0;
  bool active=false, cr=false, http11=false, hasLength=false, formType=false, hasType=false, sent=false, headOnly=false;
  uint8_t phase=0;
  Method method=GET;
  uint32_t started=0;
  size_t headerBytes=0,lineUsed=0,bodyLen=0,formUsed=0;
  char line[1024]{}, target[256]{}, host[256]{}, form[769]{};
  String extra;

  static int nibble(char c) {
    if(c>='0'&&c<='9') return c-'0';
    if(c>='a'&&c<='f') return c-'a'+10;
    if(c>='A'&&c<='F') return c-'A'+10;
    return -1;
  }
  bool requestLine() {
    char *p=strchr(line,' '); if(!p) return false; *p++=0;
    if(!strcmp(line,"GET")) method=GET;
    else if(!strcmp(line,"HEAD")) { method=GET; headOnly=true; }
    else if(!strcmp(line,"POST")) method=POST;
    else return false;
    char *v=strchr(p,' '); if(!v) return false; *v++=0;
    if(!strcmp(v,"HTTP/1.1")) http11=true;
    else if(strcmp(v,"HTTP/1.0")) return false;
    if(*p!='/' || strlen(p)>=sizeof(target)) return false;
    for(char *q=p;*q;++q) if((unsigned char)*q<=32 || *q=='#') return false;
    char *q=strchr(p,'?'); if(q) *q=0;
    strcpy(target,p); return true;
  }
  bool headerLine() {
    char *v=strchr(line,':'); if(!v||v==line) return false; *v++=0;
    // Reject whitespace before colon and obsolete folded headers.
    for(char *p=line;*p;++p) if((unsigned char)*p<=32) return false;
    while(*v==' '||*v=='\t') ++v;
    char *end=v+strlen(v);
    while(end>v&&(end[-1]==' '||end[-1]=='\t')) *--end=0;
    if(!strcasecmp(line,"Host")) {
      if(host[0]||!*v||strlen(v)>=sizeof(host)) return false;
      strcpy(host,v);
    } else if(!strcasecmp(line,"Content-Length")) {
      if(hasLength||!*v) return false;
      hasLength=true;
      for(;*v;++v) {
        if(*v<'0'||*v>'9') return false;
        bodyLen=bodyLen*10+(*v-'0');
        if(bodyLen>=sizeof(form)) return false;
      }
    } else if(!strcasecmp(line,"Transfer-Encoding")||!strcasecmp(line,"Expect")) {
      return false;
    } else if(!strcasecmp(line,"Content-Type")) {
      if(hasType) return false; hasType=true;
      static const char type[]="application/x-www-form-urlencoded";
      constexpr size_t n=sizeof(type)-1;
      formType=!strncasecmp(v,type,n)&&(v[n]==0||v[n]==';');
    }
    return true;
  }
  bool decodeForm() {
    // Decode name/value pairs to adjacent NUL-terminated strings in the
    // same buffer, never trusting URL-encoded NULs or ambiguous duplicates.
    size_t r=0,w=0;
    while(r<bodyLen) {
      size_t key=w;
      for(int part=0;part<2;++part) {
        size_t start=w;
        char delim=part?'&':'=';
        while(r<bodyLen && form[r]!=delim) {
          unsigned char c=form[r++];
          if(!part && c=='&') return false;
          if(c=='+') c=' ';
          else if(c=='%') {
            if(r+1>=bodyLen) return false;
            int hi=nibble(form[r++]),lo=nibble(form[r++]);
            if(hi<0||lo<0) return false;
            c=(hi<<4)|lo;
          }
          if(!c) return false;
          form[w++]=(char)c;
        }
        if(!part && (w==start||r==bodyLen)) return false;
        if(r<bodyLen) ++r;
        form[w++]=0;
      }
      for(size_t i=0;i<key;) {
        if(!strcmp(form+i,form+key)) return false;
        i+=strlen(form+i)+1; i+=strlen(form+i)+1;
      }
    }
    formUsed=w; return true;
  }
  static const char *reason(int code) {
    switch(code) {
      case 200:return "OK"; case 202:return "Accepted"; case 302:return "Found";
      case 400:return "Bad Request"; case 403:return "Forbidden"; case 404:return "Not Found";
      case 409:return "Conflict"; case 431:return "Request Header Fields Too Large";
      default:return "Internal Server Error";
    }
  }
  void respond(int code,const char *type,const char *body,size_t len) {
    if(sent) return; sent=true;
    socket.print("HTTP/1.1 "); socket.print(code); socket.print(" "); socket.print(reason(code));
    socket.print("\r\nConnection: close\r\nContent-Type: "); socket.print(type);
    socket.print("\r\nContent-Length: "); socket.print((unsigned)len);
    socket.print("\r\n"); socket.print(extra); socket.print("\r\n");
    if(len&&!headOnly) socket.write((const uint8_t*)body,len);
  }
  void dispatch() {
    for(size_t i=0;i<routeCount;++i) {
      if(routes[i].method==method&&!strcmp(routes[i].path,target)) {
        routes[i].fn(); reset(); return;
      }
    }
    if(fallback) fallback(); else send(404);
    reset();
  }
  void fail(int status) { send(status); reset(); }
  void reset() {
    socket.stop(); active=cr=http11=hasLength=formType=hasType=sent=headOnly=false;
    phase=0; method=GET; headerBytes=lineUsed=bodyLen=formUsed=0;
    // Do not retain Wi-Fi passwords/CSRF data in the request buffers.
    mbedtls_platform_zeroize(form,sizeof(form));
    mbedtls_platform_zeroize(line,sizeof(line));
    target[0]=host[0]=0; extra="";
  }
};

// Capture failures without enabling the library's verbose handshake logging,
 // which would expose the private registration and admission headers.
static String relayDetail="Not started";
static uint32_t relayUpgradeAt=0;
static void relayDiagnostic(const String &message){
  if(relayDetail==message)return;
  relayDetail=message;Serial.print("Relay detail: ");Serial.println(relayDetail);
}
class DiagnosticWebSocket : public WebSocketsClient {
public:
  void poll(){
    unsigned long before=_lastConnectionFail;
    WebSocketsClient::loop();
    // In the upstream library a failed TCP/TLS connect leaves its SSL client
    // allocated until the next poll. Read lastError before cleanup.
    if(_lastConnectionFail!=before && _client.status==WSC_NOT_CONNECTED && _client.ssl){
      char error[96]{};
      int code=_client.ssl->lastError(error,sizeof(error));
      if(code==-0x2700)relayDiagnostic("TLS certificate verification failed (-9984); check UTC and network interception");
      else if(code)relayDiagnostic("TCP/TLS error "+String(code)+" (check serial)");
      else relayDiagnostic("TCP/TLS connection failed (DNS, firewall or timeout)");
      if(code)Serial.printf("SSL lastError %d: %.95s\n",code,error);
    }
  }
};
Preferences prefs; TinyHttp http(80); AsyncUDP dns; DiagnosticWebSocket ws;
uint8_t seed[32], psk[32];
String keyHex, address, headers, path, apName, csrf;
bool portal=false, tunnel=false, relayReady=false, fsOK=false, allowPeers=false;
uint32_t joinAt=0, authAt=0;
bool authUsed=false;

static void wipe(void *p,size_t n){mbedtls_platform_zeroize(p,n);}
static int rng(void*,unsigned char *p,size_t n){esp_fill_random(p,n);return 0;}
static String hex(const uint8_t *p,size_t n){ static const char h[]="0123456789abcdef"; String s; s.reserve(n*2); while(n--){s+=h[*p>>4];s+=h[*p++&15];}return s; }
static String randomHex(size_t n){uint8_t b[32]; if(n>32)return "";rng(nullptr,b,n);return hex(b,n);}
static bool hash(const void *p,size_t n,uint8_t out[32]){return mbedtls_sha256((const uint8_t*)p,n,out,0)==0;}
static bool hmac(const uint8_t *key,size_t k,const char *s,uint8_t out[32]){return mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),key,k,(const uint8_t*)s,strlen(s),out)==0;}
static String b64url(const uint8_t *p,size_t n){uint8_t b[64];size_t l=0;if(mbedtls_base64_encode(b,sizeof b,&l,p,n))return "";String s;for(size_t i=0;i<l;i++){char c=b[i];if(c=='=')break;s+=c=='+'?'-':c=='/'?'_':c;}return s;}
static String digestHex(const String &s){uint8_t b[32];if(!hash(s.c_str(),s.length(),b))return "";return hex(b,32);}
static bool equal(const uint8_t *a,const uint8_t *b,size_t n){volatile uint8_t v=0;while(n--)v|=*a++^*b++;return v==0;}
static bool validId(const char *s){if(!s||strlen(s)!=32)return false;for(int i=0;i<32;i++)if(!((s[i]>='0'&&s[i]<='9')||(s[i]>='a'&&s[i]<='f')))return false;return true;}
static bool deriveIdentity(){
  uint8_t mac[6], root[32]{}, r[32]{};
  // Read the factory base MAC from eFuse, not a mutable interface MAC.
  if(esp_efuse_mac_get_default(mac)!=ESP_OK)return false;
  static constexpr char domain[]="tty-node-hardware-v1:";
  uint8_t context[sizeof(domain)-1+sizeof(mac)];
  memcpy(context,domain,sizeof(domain)-1);
  memcpy(context+sizeof(domain)-1,mac,sizeof(mac));
  // The public MAC diversifies identity; the private random seed supplies secrecy.
  bool ok=mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
    seed,sizeof(seed),context,sizeof(context),root)==0
    &&hmac(root,sizeof(root),"pointblank-tty-relay-registration-v1",r)
    &&hmac(root,sizeof(root),"pointblank-tty-relay-noise-v1",psk);
  wipe(root,sizeof root);
  if(!ok){wipe(r,sizeof r);wipe(psk,sizeof psk);return false;}
  String reg=b64url(r,32), token=b64url(psk,32);
  String admission=digestHex("tty-relay-admission-v1:"+token), lookup=digestHex("tty-relay-lookup-v1:"+token);
  address=digestHex(reg);
  apName="TTY-NODE-"+hex(mac,sizeof mac);
  wipe(r,sizeof r);
  if(reg.length()!=43||token.length()!=43||address.length()!=64||
     admission.length()!=64||lookup.length()!=64||apName.length()!=21){
    wipe(psk,sizeof psk);return false;
  }
  path="/v1/host/"+address;
  // WebSocketsClient appends CRLF itself; do not terminate the header block early.
  headers="X-TTY-Registration: "+reg+"\r\nX-TTY-Admission: "+admission+"\r\nX-TTY-Lookup: "+lookup;
  keyHex=hex(psk,sizeof psk);
  if(keyHex.length()!=64){keyHex="";wipe(psk,sizeof psk);return false;}
  return true;
}
static bool passwordKey(const char *s,const uint8_t *salt,uint8_t out[32]){return mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256,(const uint8_t*)s,strlen(s),salt,16,ITER,32,out)==0;}

// Exact Noise_NNpsk0_25519_AESGCM_SHA256 / tty-websocket-v2 primitives.
static bool mixHash(uint8_t h[32],const uint8_t *p,size_t n){mbedtls_sha256_context c;mbedtls_sha256_init(&c);int r=mbedtls_sha256_starts(&c,0);if(!r)r=mbedtls_sha256_update(&c,h,32);if(!r)r=mbedtls_sha256_update(&c,p,n);if(!r)r=mbedtls_sha256_finish(&c,h);mbedtls_sha256_free(&c);return !r;}
static bool hk(const uint8_t ck[32],const uint8_t *p,size_t n,uint8_t *out,size_t count){static const uint8_t empty=0;return mbedtls_hkdf(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),ck,32,n?p:&empty,n,&empty,0,out,count*32)==0;}
static bool gcm(bool enc,const uint8_t *key,uint32_t seq,const uint8_t *aad,size_t al,const uint8_t *in,size_t n,uint8_t *out,uint8_t *tag){
  uint8_t nonce[12]{};for(int i=0;i<4;i++)nonce[11-i]=(uint8_t)(seq>>(8*i));
  mbedtls_gcm_context g;mbedtls_gcm_init(&g);int r=mbedtls_gcm_setkey(&g,MBEDTLS_CIPHER_ID_AES,key,256);
  if(!r)r=enc?mbedtls_gcm_crypt_and_tag(&g,MBEDTLS_GCM_ENCRYPT,n,nonce,12,aad,al,in,out,16,tag):mbedtls_gcm_auth_decrypt(&g,n,nonce,12,aad,al,tag,16,in,out);
  mbedtls_gcm_free(&g);return r==0;
}
static bool x25519(const uint8_t remote[32],uint8_t pub[32],uint8_t shared[32]){
  mbedtls_ecp_group g;mbedtls_ecp_point q,r;mbedtls_mpi d,z;
  mbedtls_ecp_group_init(&g);mbedtls_ecp_point_init(&q);mbedtls_ecp_point_init(&r);mbedtls_mpi_init(&d);mbedtls_mpi_init(&z);
  size_t n=0;int rc=mbedtls_ecp_group_load(&g,MBEDTLS_ECP_DP_CURVE25519);
  if(!rc)rc=mbedtls_ecp_point_read_binary(&g,&r,remote,32);
  if(!rc)rc=mbedtls_ecp_gen_keypair(&g,&d,&q,rng,nullptr);
  if(!rc)rc=mbedtls_ecp_point_write_binary(&g,&q,MBEDTLS_ECP_PF_UNCOMPRESSED,&n,pub,32);
  if(!rc&&n!=32)rc=-1;
  if(!rc)rc=mbedtls_ecdh_compute_shared(&g,&z,&r,&d,rng,nullptr);
  if(!rc)rc=mbedtls_mpi_write_binary_le(&z,shared,32);
  uint8_t zero[32]{};bool ok=!rc&&!equal(shared,zero,32);
  mbedtls_mpi_free(&z);mbedtls_mpi_free(&d);mbedtls_ecp_point_free(&r);mbedtls_ecp_point_free(&q);mbedtls_ecp_group_free(&g);return ok;
}
static bool noise(Peer &p,const uint8_t *msg,uint8_t reply[48]){
  uint8_t ck[32]{},h[32],o[96],shared[32]{},dummy=0,tag[16];
  const char *proto="Noise_NNpsk0_25519_AESGCM_SHA256", *prologue="tty-websocket-v2";
  memcpy(ck,proto,strlen(proto));memcpy(h,ck,32);memcpy(tag,msg+32,16);
  bool ok=mixHash(h,(const uint8_t*)prologue,strlen(prologue))&&hk(ck,psk,32,o,3);
  if(ok){memcpy(ck,o,32);ok=mixHash(h,o+32,32)&&mixHash(h,msg,32)&&hk(ck,msg,32,o,2);}
  if(ok){memcpy(ck,o,32);ok=gcm(false,o+32,0,h,32,&dummy,0,&dummy,tag)&&mixHash(h,msg+32,16);}
  if(ok)ok=x25519(msg,reply,shared)&&mixHash(h,reply,32)&&hk(ck,reply,32,o,2);
  if(ok){memcpy(ck,o,32);ok=hk(ck,shared,32,o,2);}
  if(ok){memcpy(ck,o,32);ok=gcm(true,o+32,0,h,32,&dummy,0,&dummy,reply+32)&&hk(ck,nullptr,0,o,2);}
  if(ok){memcpy(p.rx,o,32);memcpy(p.tx,o+32,32);p.ri=p.ti=0;}
  wipe(ck,sizeof ck);wipe(o,sizeof o);wipe(shared,sizeof shared);return ok;
}

// All socket callbacks and filesystem writes run on Arduino's loop task.
static void drop(Peer &p,bool notify){
  if(p.stage==4)rosterDirty=true;
  char id[33];memcpy(id,p.id,sizeof id);wipe(&p,sizeof p);
  if(notify&&id[0]&&ws.isConnected()){String s="{\"type\":\"close\",\"id\":\""+String(id)+"\"}";ws.sendTXT(s);}
}
static Peer *allocatePeer(){
  // Never recycle a wiped object until the callback stack has unwound.
  if(ESP.getFreeHeap()<HEAP_RESERVE+sizeof(Peer)||heap_caps_get_largest_free_block(MALLOC_CAP_8BIT)<LARGE_BLOCK_RESERVE)return nullptr;
  for(auto &p:peers)if(!p){p=(Peer*)calloc(1,sizeof(Peer));return p;}
  return nullptr;
}
static void reapPeers(){
  for(auto &p:peers)if(p&&!p->id[0]){free(p);p=nullptr;}
}
static void saveRoster(){
  // Only authenticated room members, not pending or failed logins.
  // Coalesced snapshots, no writes for individual keystrokes.
  if(!fsOK||!rosterDirty||(uint32_t)(millis()-rosterWritten)<ROSTER_DELAY)return;
  rosterWritten=millis();
  JsonDocument d;JsonArray a=d.to<JsonArray>();
  for(auto *p:peers)if(p&&p->stage==4){JsonObject j=a.add<JsonObject>();j["session"]=p->id;j["name"]=p->name;j["joined"]=p->joined;}
  if(d.overflowed())return;
  File f=LittleFS.open("/peers.tmp","w");if(!f)return;
  size_t expected=measureJson(d);size_t written=serializeJson(d,f);f.flush();f.close();
  if(written!=expected){LittleFS.remove("/peers.tmp");return;}
  if(!LittleFS.rename("/peers.tmp","/peers.json")){LittleFS.remove("/peers.tmp");return;}
  rosterDirty=false;
}
static void clearPeers(){for(auto *p:peers)if(p&&p->id[0])drop(*p,false);}
static Peer *findPeer(const char *id){for(auto *p:peers)if(p&&p->id[0]&&!strcmp(p->id,id))return p;return nullptr;}
static bool wire(Peer &p,const uint8_t *data,size_t n){if(n>FRAME+17)return false;static uint8_t buf[32+FRAME+17];memcpy(buf,p.id,32);memcpy(buf+32,data,n);return ws.sendBIN(buf,n+32);}
static bool secure(Peer &p,uint8_t type,const char *s,size_t n){
  if(!p.id[0]||p.ti==UINT32_MAX||n>FRAME-1)return false;
  static uint8_t plain[FRAME],cipher[FRAME+16];plain[0]=type;memcpy(plain+1,s,n);
  bool ok=gcm(true,p.tx,p.ti,nullptr,0,plain,n+1,cipher,cipher+n+1)&&wire(p,cipher,n+17);
  wipe(plain,n+1);if(ok)++p.ti;return ok;
}
static bool output(Peer &p,const char *s){if(!secure(p,1,s,strlen(s))){drop(p);return false;}return true;}
static bool control(Peer &p,const char *s){if(!secure(p,0,s,strlen(s))){drop(p);return false;}return true;}

// Fixed-size records: append only, bounded disk use, checksum skips torn records.
static uint32_t checksum(const Record &r){uint32_t h=2166136261u;const uint8_t *b=(const uint8_t*)&r.len;for(size_t i=0;i<sizeof(r)-4;i++){h^=b[i];h*=16777619u;}return h;}
static bool persist(const char *s){
  if(!fsOK)return false;File f=LittleFS.open(LOG,"r");size_t bytes=f?f.size():0;if(f)f.close();
  if(bytes%sizeof(Record)||bytes>=RECORDS*sizeof(Record)){if(LittleFS.exists(OLD)&&!LittleFS.remove(OLD))return false;if(!LittleFS.rename(LOG,OLD))return false;}
  Record r{};r.len=strnlen(s,sizeof r.text);memcpy(r.text,s,r.len);r.checksum=checksum(r);
  f=LittleFS.open(LOG,"a");if(!f)return false;size_t n=f.write((uint8_t*)&r,sizeof r);f.flush();f.close();return n==sizeof r;
}
static size_t countRecords(const char *path){File f=LittleFS.open(path,"r");size_t n=f?f.size()/sizeof(Record):0;if(f)f.close();return n;}
static void replayFile(Peer &p,const char *path,size_t from){
  File f=LittleFS.open(path,"r");if(!f)return;size_t count=f.size()/sizeof(Record);if(from>=count||!f.seek(from*sizeof(Record)))return;
  Record r;char s[251];for(size_t i=from;i<count&&p.id[0];i++){if(f.read((uint8_t*)&r,sizeof r)!=sizeof r)break;if(r.len>sizeof r.text||r.checksum!=checksum(r))continue;memcpy(s,r.text,r.len);s[r.len]=0;if(!output(p,s))break;delay(0);}f.close();
}
static void history(Peer &p){if(!fsOK){output(p,"[history unavailable]\r\n");return;}size_t a=countRecords(OLD),b=countRecords(LOG);if(b<REPLAY&&a)replayFile(p,OLD,a>REPLAY-b?a-(REPLAY-b):0);if(p.id[0]&&b)replayFile(p,LOG,b>REPLAY?b-REPLAY:0);}
static void enterRoom(Peer &p){p.stage=4;p.joined=(uint32_t)time(nullptr);rosterDirty=true;p.used=0;p.overflow=false;if(!output(p,"\r\nTTY NODE / persistent chat\r\n/history  /who  /quit\r\n--- recent messages ---\r\n"))return;history(p);if(p.id[0])output(p,"--- live ---\r\n> ");}
static void redraw(Peer &p){if(!output(p,"> "))return;if(p.used){p.line[p.used]=0;output(p,p.line);}}
static void submit(Peer &p){
  p.line[p.used]=0;
  if(p.stage==3){
    if(!output(p,"\r\n"))return;
    if(authUsed&&millis()-authAt<1500){wipe(p.line,sizeof p.line);p.used=0;p.overflow=false;output(p,"Try again shortly. Password: ");return;}
    authAt=millis();authUsed=true;uint8_t v[32]{};bool ok=!p.overflow&&passwordKey(p.line,cfg.salt,v)&&equal(v,cfg.verifier,32);wipe(v,32);wipe(p.line,sizeof p.line);p.used=0;p.overflow=false;
    if(ok){enterRoom(p);return;}if(++p.failures>=3){output(p,"Access denied.\r\n");drop(p);return;}output(p,"Incorrect. Password: ");return;
  }
  if(p.stage!=4)return;
  if(!output(p,"\r\n"))return;
  if(p.overflow){p.used=0;p.overflow=false;output(p,"[line too long]\r\n> ");return;}
  if(!p.used){output(p,"> ");return;}
  if(!strcmp(p.line,"/quit")){drop(p);return;}
  if(!strcmp(p.line,"/history")){p.used=0;history(p);if(p.id[0])redraw(p);return;}
  if(!strcmp(p.line,"/who")){p.used=0;for(auto *q:peers)if(q&&q->stage==4&&p.id[0]){char s[40];snprintf(s,sizeof s,"  %s\r\n",q->name);output(p,s);}if(p.id[0])redraw(p);return;}
  if(p.lastPost&&millis()-p.lastPost<600){p.used=0;output(p,"[slow down]\r\n> ");return;}
  p.lastPost=millis();char msg[250];time_t t=time(nullptr);struct tm tm{};gmtime_r(&t,&tm);char stamp[10];strftime(stamp,sizeof stamp,"%H:%M",&tm);
  // Limit displayed body so that every persisted record is complete.
  snprintf(msg,sizeof msg,"[%s] %s: %.205s\r\n",stamp,p.name,p.line);p.used=0;
  if(!persist(msg)){output(p,"[storage write failed; message not sent]\r\n> ");return;}
  for(auto *q:peers)if(q&&q->stage==4){if(!output(*q,"\r\x1b[2K"))continue;if(!output(*q,msg))continue;redraw(*q);}
}
static void terminalBytes(Peer &p,const uint8_t *data,size_t n){
  p.received+=n;
  for(size_t i=0;i<n&&p.id[0];i++){uint8_t c=data[i];if(c=='\n'&&p.cr){p.cr=false;continue;}p.cr=c=='\r';
    if(c=='\r'||c=='\n'){submit(p);continue;}
    if(c==3){p.used=0;p.overflow=false;wipe(p.line,sizeof p.line);output(p,p.stage==3?"\r\nPassword: ":"^C\r\n> ");continue;}
    if(c==8||c==127){if(p.used){p.line[--p.used]=0;if(p.stage==4)output(p,"\b \b");}continue;}
    // ASCII only; discard terminal escape sequences and other controls.
    if(c==27){while(i+1<n&&!(data[i+1]>='@'&&data[i+1]<='~'))i++;if(i+1<n)i++;continue;}
    if(c<32||c>126)continue;if(p.used>=LINE){p.overflow=true;continue;}p.line[p.used++]=(char)c;
    if(p.stage==4){char s[2]={(char)c,0};if(!output(p,s))return;}
  }
}
static void handleControl(Peer &p,const char *data,size_t n){
  JsonDocument d;if(deserializeJson(d,data,n)){drop(p);return;}const char *type=d["type"]|"";
  if(p.stage==2){if(strcmp(type,"hello")||(d["v"]|0)!=1){control(p,"{\"type\":\"error\",\"code\":\"expired\",\"message\":\"Open a new chat connection\"}");drop(p);return;}
    const char *u=d["user"]|"guest";size_t k=0;for(;*u&&k<24;u++){char c=*u;if((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='_'||c=='-')p.name[k++]=c;}if(!k)strcpy(p.name,"guest");
    // No resume or SSH host key advertised: this is an ephemeral chat attachment.
    if(!control(p,"{\"type\":\"ready\",\"v\":1}"))return;
    if(cfg.locked){p.stage=3;output(p,"TTY NODE / protected chat\r\nPassword: ");}else enterRoom(p);return;
  }
  if(!strcmp(type,"bye")){drop(p);return;}
  if(!strcmp(type,"ping")){char reply[64];snprintf(reply,sizeof reply,"{\"type\":\"pong\",\"in\":%lu}",(unsigned long)p.received);control(p,reply);return;}
  if(!strcmp(type,"resize"))return;
  // Explicitly reject unsupported desktop/file/session operations.
  control(p,"{\"type\":\"error\",\"code\":\"unsupported\",\"message\":\"Chat only\"}");drop(p);
}
static void onFrame(uint8_t *data,size_t n){
  if(n<32)return;char id[33];memcpy(id,data,32);id[32]=0;if(!validId(id))return;Peer *p=findPeer(id);if(!p)return;if(n<32+17||n>32+FRAME+16){drop(*p);return;}
  p->last=millis();data+=32;n-=32;
  if(p->stage==1){uint8_t reply[48];if(n!=48||!noise(*p,data,reply)||!wire(*p,reply,48)){drop(*p);return;}p->stage=2;return;}
  if(p->ri==UINT32_MAX||n<17){drop(*p);return;}static uint8_t plain[FRAME+1];size_t k=n-16;
  if(!gcm(false,p->rx,p->ri,nullptr,0,data,k,plain,data+k)){drop(*p);return;}++p->ri;
  if(plain[0]==0)handleControl(*p,(const char*)plain+1,k-1);else if(plain[0]==1&&p->stage>=3)terminalBytes(*p,plain+1,k-1);else drop(*p);wipe(plain,k);
}
static void event(WStype_t t,uint8_t *data,size_t n){
  if(t==WStype_DISCONNECTED){
    relayUpgradeAt=0;relayReady=false;allowPeers=false;clearPeers();
    // Current arduinoWebSockets exposes the HTTP status in the reason; older
    // releases may supply no reason. Never log arbitrary remote payloads.
    String reason; if(data && n && n<=96){for(size_t i=0;i<n;i++)reason+=(char)data[i];}
    int pos=reason.indexOf("HTTP ");
    if(pos>=0 && reason.length()>=(unsigned)(pos+8)){
      String code=reason.substring(pos+5,pos+8);
      if(code[0]>='1'&&code[0]<='5'&&isDigit(code[1])&&isDigit(code[2]))
        relayDiagnostic("WebSocket upgrade HTTP "+code);
    }else if(reason=="Header response timeout")relayDiagnostic("WebSocket upgrade timed out");
    else if(reason=="Connection lost")relayDiagnostic("Relay transport disconnected");
    else if(reason=="WebSocket handshake failed")relayDiagnostic("WebSocket upgrade rejected");
    else if(!relayDetail.startsWith("TCP/TLS")&&!relayDetail.startsWith("TLS certificate")&&!relayDetail.startsWith("WebSocket upgrade")&&!relayDetail.startsWith("Registration ACK"))
      relayDiagnostic("Relay socket disconnected (no HTTP status reported)");
    return;
  }
  if(t==WStype_CONNECTED){relayUpgradeAt=millis();relayDiagnostic("HTTP 101; waiting for registration ACK");relayReady=false;allowPeers=false;clearPeers();return;}
  if(t==WStype_BIN){onFrame(data,n);return;}
  if(t==WStype_FRAGMENT_BIN_START||t==WStype_FRAGMENT_TEXT_START||t==WStype_FRAGMENT||t==WStype_FRAGMENT_FIN){ws.disconnect();return;}
  if(t!=WStype_TEXT||n>128)return;JsonDocument d;if(deserializeJson(d,data,n))return;const char *type=d["type"]|"";
  if(!strcmp(type,"ready")){relayReady=true;relayUpgradeAt=0;relayDiagnostic("REGISTERED / ONLINE");return;}
  const char *id=d["id"]|"";if(!validId(id))return;
  if(!strcmp(type,"close")){Peer *p=findPeer(id);if(p)drop(*p,false);return;}
  if(!strcmp(type,"open")&&!findPeer(id)){
    Peer *p=allowPeers?allocatePeer():nullptr;
    if(!p){String reject="{\"type\":\"close\",\"id\":\""+String(id)+"\"}";ws.sendTXT(reject);return;}
    strcpy(p->id,id);p->stage=1;p->last=millis();
  }
}

// AP+STA provisioning: only the phone/operator accepts upstream network terms.
// All setup access points are open, including recovery. NAT is never left on
// after onboarding. No MAC spoofing, cookie copying, or automatic portal login.
static constexpr uint32_t JOIN_TIMEOUT=45000, RELAY_TIMEOUT=60000,
  NAT_TIMEOUT=600000, FINISH_GRACE=300000, PROBE_PERIOD=20000;
static IPAddress apIP(192,168,4,1), apMask(255,255,255,0);
static bool joining=false, hadIP=false, natOn=false, dnsOn=false, candidate=false;
static bool wantJoin=false, wantNat=false, wantVerify=false, wantFinish=false;
static bool wantStopNat=false, saveFailed=false, scanning=false, wantScan=false;
static String scanResults="[]";
static uint32_t lastIPAt=0, lastReadyAt=0, natAt=0, lastProbe=0, lastNtp=0;
static bool seenReady=false;
static int probeCode=0;
static String note="Select a network to begin.";
static Config pending{};
static bool hasIP(){return WiFi.status()==WL_CONNECTED && WiFi.localIP()!=IPAddress(0,0,0,0);}
static bool configured(){return cfg.magic==CFG_MAGIC&&cfg.ssid[0]&&cfg.locked<=1;}
static String setupURL(){return "http://"+apIP.toString()+"/";}
static bool sameSubnet(IPAddress a,IPAddress b,IPAddress mask){return ((uint32_t)a&(uint32_t)mask)==((uint32_t)b&(uint32_t)mask);}
static bool overlaps(IPAddress ap){return hasIP()&&(sameSubnet(ap,WiFi.localIP(),WiFi.subnetMask())||sameSubnet(ap,WiFi.localIP(),apMask));}
// Minimal wildcard DNS. Bind to setup AP only, so upstream (STA) DNS stays intact.
// No forwarding, recursion or AAAA synthesis. Ignore malformed/oversized questions.
static size_t captiveDNSReply(const uint8_t *query,size_t n,const uint8_t ip[4],uint8_t *out,size_t cap){
  if(n<17||n>1232||(query[2]&0xf8)||query[4]!=0||query[5]!=1||
     query[6]||query[7]||query[8]||query[9])return 0;
  size_t pos=12;
  for(;;){
    if(pos>=n||pos-12>=255)return 0;
    uint8_t label=query[pos++];
    if(!label)break;
    if(label>63||label>n-pos)return 0;
    pos+=label;
  }
  if(pos+4>n)return 0;
  uint16_t type=(uint16_t(query[pos])<<8)|query[pos+1];
  uint16_t cls=(uint16_t(query[pos+2])<<8)|query[pos+3];
  size_t end=pos+4;
  bool answer=cls==1&&(type==1||type==255);
  if(end+(answer?16:0)>cap)return 0;
  memcpy(out,query,end);
  out[2]=0x84|(query[2]&1);out[3]=0; // QR, AA; preserve RD but no recursion
  out[6]=out[8]=out[9]=out[10]=out[11]=0;out[7]=answer?1:0;
  if(answer){
    static const uint8_t rr[]={0xc0,0x0c,0,1,0,1,0,0,0,0,0,4};
    memcpy(out+end,rr,sizeof rr);memcpy(out+end+sizeof rr,ip,4);end+=16;
  }
  return end;
}
static void stopDNS(){if(dnsOn){dns.close();dnsOn=false;}}
static void startDNS(){
  if(!portal||natOn||dnsOn)return;
  const IPAddress bindIP=apIP, mask=apMask;
  dns.onPacket([bindIP,mask](AsyncUDPPacket &pkt){
    if(pkt.localIP()!=bindIP||!sameSubnet(pkt.remoteIP(),bindIP,mask))return;
    uint8_t ip[4]={bindIP[0],bindIP[1],bindIP[2],bindIP[3]}, reply[288];
    size_t n=captiveDNSReply(pkt.data(),pkt.length(),ip,reply,sizeof reply);
    if(n)pkt.write(reply,n);
  });
  dnsOn=dns.listen(bindIP,53);
  Serial.printf("Captive DNS: %s at %s\n",dnsOn?"ACTIVE":"FAILED",bindIP.toString().c_str());
}
static void stopTunnel(){if(tunnel){ws.disconnect();tunnel=false;}relayUpgradeAt=0;relayReady=false;allowPeers=false;clearPeers();}
static void stopNAT(){if(natOn){WiFi.AP.enableNAPT(false);natOn=false;} }
static bool apDNS(IPAddress resolver){return WiFi.softAPConfig(apIP,apIP,apMask,IPAddress(0,0,0,0),resolver);}
static void localOnly(){stopNAT();stopDNS();if(portal){if(!apDNS(apIP))Serial.println("Setup DHCP/DNS config failed.");startDNS();}}
static void logSetup(){Serial.printf("\nSetup Wi-Fi: %s (OPEN, no password)\nPortal: %s\n",apName.c_str(),setupURL().c_str());}
// Avoid overlapping the upstream subnet (common with travel routers).
static bool fixSubnet(){
  if(!overlaps(apIP))return true;
  const IPAddress alternatives[]={IPAddress(172,31,250,1),IPAddress(10,253,253,1),IPAddress(192,168,251,1)};
  for(const auto &a:alternatives)if(!overlaps(a)){
    stopNAT();stopDNS();apIP=a;if(!apDNS(apIP))return false;startDNS();logSetup();
    note="Setup subnet changed to avoid an upstream conflict. Rejoin setup Wi-Fi and open "+setupURL();
    // Force a fresh DHCP lease on the new subnet. All stations are setup users.
    esp_wifi_deauth_sta(0);return true;
  }
  note="Upstream subnet overlaps every setup subnet; use another network.";return false;
}
static bool startPortal(bool keepStation){
  if(portal)return true;
  if(!keepStation){stopTunnel();WiFi.setAutoReconnect(false);WiFi.disconnect(false,false);joining=false;hadIP=false;}
  if(!WiFi.mode(WIFI_AP_STA)){Serial.println("Setup AP+STA mode failed.");return false;}
  if(!WiFi.softAP(apName.c_str(),nullptr,1,0,2)){Serial.println("Setup AP failed");return false;}
  apIP=IPAddress(192,168,4,1);
  if(!apDNS(apIP)){Serial.println("Setup AP DHCP/IP configuration failed.");WiFi.softAPdisconnect(true);return false;}
  csrf=randomHex(16);portal=true;http.begin();
  if(!fixSubnet())Serial.println("Setup subnet conflict; NAT disabled.");
  startDNS();
  logSetup();return true;
}
static void closePortal(){
  stopNAT();stopDNS();http.stop();portal=false;csrf="";
  WiFi.softAPdisconnect(true);WiFi.mode(WIFI_STA);
  Serial.println("Setup hotspot closed.");
}
static void beginJoin(){
  if(scanning){WiFi.scanDelete();scanning=false;}
  stopTunnel();localOnly();WiFi.setAutoReconnect(false);WiFi.disconnect(false,false);
  WiFi.mode(portal?WIFI_AP_STA:WIFI_STA);WiFi.setMinSecurity(WIFI_AUTH_OPEN);
  const Config &c=candidate?pending:cfg;
  WiFi.begin(c.ssid,c.wifi);joining=true;hadIP=false;seenReady=false;saveFailed=false;
  joinAt=millis();lastIPAt=joinAt;lastReadyAt=joinAt;probeCode=0;lastProbe=0;lastNtp=0;
  WiFi.setAutoReconnect(true);note="Joining upstream Wi-Fi...";
}
static void startTunnel(){
  relayUpgradeAt=0;
  const size_t bundleSize=(uintptr_t)ttyCABundleEnd-(uintptr_t)ttyCABundleStart;
  if(!bundleSize||esp_crt_bundle_set(ttyCABundleStart,bundleSize)!=ESP_OK){
    relayDiagnostic("SDK CA bundle unavailable or invalid; TLS not attempted");return;
  }
  relayDiagnostic("Starting authenticated TLS/WebSocket (SDK CA bundle)");
  // ESP32 Arduino 3.3.x + arduinoWebSockets 2.7.x bundle API.
  ws.beginSslWithBundle(HOST,443,path.c_str(),ttyCABundleStart,bundleSize,"");
  ws.setExtraHeaders(headers.c_str());
  ws.onEvent(event);ws.setReconnectInterval(10000);ws.enableHeartbeat(20000,5000,2);tunnel=true;
}
static bool enablePhoneNAT(){
  if(!portal||!hasIP()||relayReady){note="Phone authorization is not needed or upstream Wi-Fi is not connected.";return false;}
  if(!fixSubnet())return false;
  // DHCP advertises the upstream network's DNS, not a public resolver which
  // might be blocked by its captive portal. Phone must renew its DHCP lease.
  IPAddress upstreamDNS=WiFi.dnsIP(0);
  if(upstreamDNS==IPAddress(0,0,0,0))upstreamDNS=WiFi.dnsIP(1);
  if(upstreamDNS==IPAddress(0,0,0,0)||sameSubnet(upstreamDNS,apIP,apMask)){
    note="No usable upstream DNS from DHCP. Try reconnecting or another network.";return false;
  }
  stopDNS();
  esp_netif_t *sta=esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
  if(!sta||esp_netif_set_default_netif(sta)!=ESP_OK||!apDNS(upstreamDNS)||!WiFi.AP.enableNAPT(true)){
    WiFi.AP.enableNAPT(false);localOnly();note="NAPT/DHCP configuration failed. Check Arduino ESP32 core and board support.";return false;
  }
  natOn=true;natAt=millis();note="Phone routing active for 10 minutes. Rejoin setup Wi-Fi to refresh DNS, then open the network login link in your normal browser.";
  // No forced deauth here: the operator can read instructions before rejoining.
  return true;
}
// Unauthenticated HTTP probe is only a hint: 204 does NOT prove the TTY relay
// is reachable. Never follow redirects, post credentials, or trust probe body.
static void probeInternet(){
  if(!hasIP())return;
  // Only parse the status line; no HTTPClient, redirect handler or response body.
  WiFiClient probe;probeCode=-1;
  if(probe.connect("connectivitycheck.gstatic.com",80,1800)){
    static const char req[]="GET /generate_204 HTTP/1.1\r\nHost: connectivitycheck.gstatic.com\r\nConnection: close\r\n\r\n";
    if(probe.write((const uint8_t*)req,sizeof req-1)==sizeof req-1){
      char line[32]{};size_t used=0;uint32_t started=millis();
      while((uint32_t)(millis()-started)<1800&&used<sizeof line-1){
        if(!probe.available()){if(!probe.connected())break;delay(2);continue;}
        int c=probe.read();if(c<0)continue;if(c=='\n')break;line[used++]=(char)c;
      }
      if(used>=12&&(!strncmp(line,"HTTP/1.0 ",9)||!strncmp(line,"HTTP/1.1 ",9))&&line[9]>='1'&&line[9]<='5'&&line[10]>='0'&&line[10]<='9'&&line[11]>='0'&&line[11]<='9')
        probeCode=(line[9]-'0')*100+(line[10]-'0')*10+line[11]-'0';
    }
    probe.stop();
  }
  lastProbe=millis();Serial.printf("Internet probe HTTP=%d\n",probeCode);
}
static bool isAPClient(){return portal&&http.client().localIP()==apIP&&sameSubnet(http.client().remoteIP(),apIP,apMask);}
static bool isSetupClient(){String h=http.hostHeader();return isAPClient()&&(h==apIP.toString()||h==apIP.toString()+":80");}
static void noCache(){http.sendHeader("Cache-Control","no-store");http.sendHeader("X-Content-Type-Options","nosniff");http.sendHeader("Referrer-Policy","no-referrer");http.sendHeader("X-Frame-Options","DENY");}
static bool printable(const String &s){for(unsigned i=0;i<s.length();i++)if((uint8_t)s[i]<32||(uint8_t)s[i]>126)return false;return true;}
static bool authorized(){if(!isSetupClient()||http.arg("csrf")!=csrf){http.send(403);return false;}return true;}
static void accepted(){noCache();http.send(202,"text/plain","Accepted. Check connection status.");}
// Keep page source in ordinary C++ literals: Arduino auto-prototype generation
// can misread raw HTML/JavaScript as C++ declarations.
static const char PAGE[] PROGMEM=
  "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>TTY NODE</title><style>body{font:"
  "14px monospace;background:#111;color:#ddd;max-width:560px;margin:24px auto;padding:16px}input,select,button{box-sizing:border-box;width:100%;font:inherit;color:"
  "inherit;background:#222;border:1px solid #666;padding:10px;margin:5px 0 13px}button{cursor:pointer}button:disabled{opacity:.4}h1{font-size:20px}h2{font-size:15p"
  "x;border-top:1px solid #555;padding-top:14px}pre{white-space:pre-wrap;overflow-wrap:anywhere;border:1px solid #666;padding:12px}a{color:#ddd}p{line-height:1.5}."
  "muted{color:#aaa}[hidden]{display:none!important}</style><h1>TTY NODE / SETUP</h1><p>Setup Wi-Fi is open. Use only in a trusted location. Credentials are not protected over open Wi-Fi.</p><p>Permanent Relay key (treat as an access credential):</p><pre id=\"key\">Loadi"
  "ng...</pre><button id=\"copy\">Copy address</button><h2>UPSTREAM WI-FI</h2><button id=\"scan\">Scan networks</button><select id=\"networks\" hidden><option value=\"\">C"
  "hoose a discovered network</option></select><form id=\"cfg\"><label>Wi-Fi SSID<input name=\"ssid\" maxlength=\"32\" required autocomplete=\"off\"></label><label>Wi-Fi p"
  "assword (blank for open networks)<input type=\"password\" name=\"wifi\" maxlength=\"64\" autocomplete=\"new-password\"></label><label>Chat access<select name=\"mode\"><op"
  "tion value=\"keep\">Keep existing room settings (if configured)</option><option value=\"locked\">Password protected</option><option value=\"open\">Open to anyone hold"
  "ing Relay key</option></select></label><label>New room password (8-64 ASCII characters, if changing to protected)<input type=\"password\" name=\"room\" maxlength=\"6"
  "4\" autocomplete=\"new-password\"></label><button>Connect and save when online</button></form><h2>CONNECTION STATUS</h2><pre id=\"status\">Connecting to setup portal"
  "...</pre><p id=\"note\"></p><section id=\"assist\" hidden><h2>PHONE-ASSISTED NETWORK LOGIN</h2><p>Use only on networks that permit the node to connect. This tempora"
  "rily routes your phone through the node so you can personally accept the upstream terms. No automatic acceptance.</p><button id=\"nat\">Enable phone routing (10 m"
  "in)</button><div id=\"login\" hidden><p>Remain connected to this setup Wi-Fi. Disconnect and rejoin it once to refresh DHCP/DNS. Open the link in Safari/Chrome, n"
  "ot the small captive popup. If necessary temporarily disable cellular data or VPN while logging in.</p><p><a href=\"http://neverssl.com/\" target=\"_blank\" rel=\"no"
  "opener noreferrer\">Open upstream login page (HTTP trigger)</a></p><p>Complete the upstream portal and return to this page. If it did not open, use the phone's W"
  "i-Fi network sign-in prompt or another plain HTTP site. Do not ignore HTTPS certificate warnings.</p><button id=\"stop\">Stop phone routing</button></div><button "
  "id=\"verify\">Verify internet and relay</button></section><button id=\"finish\" hidden>Finish setup now</button><p class=\"muted\">Finish closes the setup hotspot. Otherwise it closes 5 minutes after"
  " relay registration and configuration save. If it disappears after success, reconnect your phone to its usual network and open TTY. This address remains the s"
  "ame. Serial command p restarts setup, even if the hotspot is already running.</p><script>\n"
  "const $=id=>document.getElementById(id);let csrf='',init=false,busy=false;\n"
  "async function post(path,body=new URLSearchParams()){body.set('csrf',csrf);const r=await fetch(path,{method:'POST',body,cache:'no-store'});if(!r.ok)throw Error("
  "await r.text()||r.status);}\n"
  "async function refresh(){try{const r=await fetch('/info',{cache:'no-store'});if(!r.ok)throw Error(r.status);const j=await r.json();csrf=j.csrf;$('key').textCont"
  "ent=j.key;if(!init){$('cfg').ssid.value=j.ssid||'';$('cfg').mode.value=j.configured?'keep':'locked';init=true;}$('status').textContent='Wi-Fi: '+j.wifi+'\\nIP: '"
  "+(j.ip||'-')+'\\nInternet probe: '+j.probe+'\\nClock: '+j.clock+'\\nTTY relay: '+j.relay+'\\nRelay detail: '+(j.relayDetail||'-')+'\\nConfig: '+j.config+'\\nPhone routing: '+j.nat;$('note').textContent=j.no"
  "te;$('assist').hidden=!j.assist;$('nat').disabled=j.routing;$('login').hidden=!j.routing;$('finish').hidden=!j.finish;$('scan').disabled=!j.canScan;const ns=$('"
  "networks');if(j.networks&&JSON.stringify(j.networks)!==ns.dataset.rows){ns.dataset.rows=JSON.stringify(j.networks);ns.replaceChildren(new Option('Choose a disco"
  "vered network',''));for(const n of j.networks)ns.add(new Option(n.ssid+' ('+n.rssi+' dBm, '+(n.open?'open':'secured')+')',n.ssid));ns.hidden=!j.networks.length;"
  "}}catch(e){$('note').textContent='Setup link interrupted. Rejoin TTY Wi-Fi and reload. Check serial s for status or p to restart the hotspot.';}}\n"
  "async function act(path,b){if(busy)return;busy=true;try{await post(path,b);await refresh();}catch(e){$('note').textContent=String(e);}finally{busy=false;}}\n"
  "$('scan').onclick=()=>act('/scan');$('networks').onchange=e=>{if(e.target.value)$('cfg').ssid.value=e.target.value;};$('cfg').onsubmit=e=>{e.preventDefault();ac"
  "t('/save',new URLSearchParams(new FormData(e.target)));};$('nat').onclick=()=>act('/nat');$('stop').onclick=()=>act('/stop');$('verify').onclick=()=>act('/verif"
  "y');$('finish').onclick=()=>act('/finish');$('copy').onclick=async()=>{try{await navigator.clipboard.writeText($('key').textContent);}catch(e){const t=document."
  "createRange();t.selectNodeContents($('key'));const s=getSelection();s.removeAllRanges();s.addRange(t);}};refresh();setInterval(refresh,2000);\n"
  "</script></html>";
static void setupHttp(){
  http.on("/",TinyHttp::GET,[](){if(!isSetupClient()){if(isAPClient()&&!natOn){noCache();http.sendHeader("Location",setupURL(),true);http.send(302);}else http.send(404);return;}noCache();http.send_P(200,"text/html; charset=utf-8",PAGE);});
  http.on("/info",TinyHttp::GET,[](){
    if(!isSetupClient()){http.send(404);return;}noCache();JsonDocument d;d["key"]=keyHex;d["csrf"]=csrf;d["ssid"]=candidate?pending.ssid:cfg.ssid;d["configured"]=configured();
    d["wifi"]=hasIP()?"associated / DHCP OK":joining?"associating":"not connected";d["ip"]=hasIP()?WiFi.localIP().toString():String("");
    d["probe"]=relayReady?"relay reachable":probeCode==204?"HTTP 204 (not definitive)":probeCode>=200?"portal or HTTP interception possible":probeCode<0?"unreachable / DNS or firewall":"not checked";
    time_t utc=time(nullptr);struct tm clockTm{};char stamp[24]{};
    if(utc>=1700000000&&gmtime_r(&utc,&clockTm)&&strftime(stamp,sizeof stamp,"%Y-%m-%d %H:%M:%S UTC",&clockTm))
      d["clock"]=stamp;
    else d["clock"]="waiting for NTP";d["relay"]=relayReady?"REGISTERED / ONLINE":tunnel?"connecting":"waiting";
    d["relayDetail"]=relayDetail;d["config"]=saveFailed?"save failed":candidate?"pending successful relay":configured()?"stored":"not configured";
    d["canScan"]=!joining&&!hasIP()&&!scanning;JsonDocument scans;if(!deserializeJson(scans,scanResults))d["networks"]=scans.as<JsonArrayConst>();
    unsigned live=0;for(auto *p:peers)if(p&&p->stage==4)++live;d["peers"]=live;d["heap"]=ESP.getFreeHeap();
    d["nat"]=natOn?"enabled temporarily":"disabled";d["routing"]=natOn;d["assist"]=hasIP()&&!relayReady&&!saveFailed;d["finish"]=relayReady&&!candidate&&!saveFailed;d["note"]=note;
    String s;serializeJson(d,s);http.send(200,"application/json",s);
  });
  http.on("/save",TinyHttp::POST,[](){
    if(!authorized())return;if(scanning){http.send(409,"text/plain","Wait for Wi-Fi scan to finish, then retry.");return;}
    String s=http.arg("ssid"),w=http.arg("wifi"),m=http.arg("mode"),p=http.arg("room");
    bool validWifi=w.length()==0||(w.length()>=8&&w.length()<=63);
    // 64-character WPA2 PSKs must be hexadecimal. Avoid regex dependencies.
    if(w.length()==64){validWifi=true;for(unsigned i=0;i<64;i++){char c=w[i];if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')||(c>='A'&&c<='F')))validWifi=false;}}
    if(!s.length()||s.length()>32||!validWifi||(m!="open"&&m!="locked"&&m!="keep")||(m=="keep"&&!configured())||(m=="locked"&&(p.length()<8||p.length()>64||!printable(p)))){http.send(400,"text/plain","Invalid Wi-Fi or room configuration.");return;}
    Config c{};c.magic=CFG_MAGIC;memcpy(c.ssid,s.c_str(),s.length());memcpy(c.wifi,w.c_str(),w.length());c.locked=m=="keep"?cfg.locked:m=="locked";
    if(m=="keep"){memcpy(c.salt,cfg.salt,sizeof c.salt);memcpy(c.verifier,cfg.verifier,sizeof c.verifier);}
    else if(c.locked){rng(nullptr,c.salt,sizeof c.salt);if(!passwordKey(p.c_str(),c.salt,c.verifier)){wipe(&c,sizeof c);http.send(500,"text/plain","Password derivation failed");return;}}
    allowPeers=false;pending=c;wipe(&c,sizeof c);candidate=true;wantJoin=true;accepted();
  });
  http.on("/scan",TinyHttp::POST,[](){if(!authorized())return;if(joining||hasIP()||scanning){http.send(409,"text/plain","Scan unavailable while joining or online");return;}wantScan=true;accepted();});
  http.on("/nat",TinyHttp::POST,[](){if(!authorized())return;wantNat=true;accepted();});
  http.on("/stop",TinyHttp::POST,[](){if(!authorized())return;wantStopNat=true;accepted();});
  http.on("/verify",TinyHttp::POST,[](){if(!authorized())return;wantVerify=true;accepted();});
  http.on("/finish",TinyHttp::POST,[](){if(!authorized())return;if(!relayReady||candidate||saveFailed){http.send(409,"text/plain","Relay or configuration not ready");return;}wantFinish=true;accepted();});
  http.onNotFound([](){if(!isAPClient()||natOn){http.send(404);return;}noCache();http.sendHeader("Location",setupURL(),true);http.send(302,"text/plain","");});
}
void setup(){
  Serial.begin(115200);WiFi.persistent(false);WiFi.mode(WIFI_STA);
  Serial.println("TTY Node v11: p=reopen setup, s=status, k=private TTY key.");
  if(!prefs.begin("tty-node",false)){Serial.println("NVS unavailable");return;}
  size_t stored=prefs.getBytesLength("seed");bool fresh=stored==0;
  if(stored==32){if(prefs.getBytes("seed",seed,32)!=32){Serial.println("Identity read failed");return;}}
  else if(stored==0){rng(nullptr,seed,32);if(prefs.putBytes("seed",seed,32)!=32){Serial.println("Identity write failed");return;}}
  else{Serial.println("Invalid seed; refusing to replace identity");return;}
  bool identityOK=deriveIdentity();wipe(seed,sizeof seed);
  if(!identityOK){Serial.println("Identity derivation failed");return;}
  fsOK=LittleFS.begin(fresh);if(!fsOK)Serial.println("LittleFS mount failed; chat writes disabled.");
  // A reboot invalidates all old transport sessions. Never reload crypto state.
  if(fsOK){LittleFS.remove("/peers.tmp");LittleFS.remove("/peers.json");File f=LittleFS.open("/peers.json","w");if(f){f.print("[]");f.close();}rosterDirty=true;}

  if(prefs.getBytesLength("config")==sizeof cfg)prefs.getBytes("config",&cfg,sizeof cfg);
  cfg.ssid[32]=0;cfg.wifi[64]=0;setupHttp();
  if(configured())beginJoin();else startPortal(false);
}
void loop(){
  reapPeers();saveRoster();
  if(!keyHex.length()){delay(1000);return;}
  if(Serial.available()){
    char cmd=Serial.read();
    if(cmd=='p'){
      // Recover even when software believes an unreachable AP is still running.
      // Keep upstream STA, pending credentials, relay and peer state intact.
      if(portal)closePortal();
      if(startPortal(true)){lastReadyAt=millis();note="Setup hotspot restarted. Rejoin it and open the printed portal IP.";}
      else Serial.println("Setup hotspot restart failed; send p to retry.");
    }else if(cmd=='s'){
      Serial.printf("Wi-Fi status=%d STA IP=%s channel=%d\n",(int)WiFi.status(),WiFi.localIP().toString().c_str(),(int)WiFi.channel());
      Serial.printf("Probe HTTP=%d clock=%s relay=%s config=%s heap=%lu\n",probeCode,time(nullptr)>=1700000000?"valid":"waiting",relayReady?"REGISTERED":tunnel?"connecting":"waiting",candidate?"pending":configured()?"stored":"none",(unsigned long)ESP.getFreeHeap());
      Serial.printf("Relay detail: %s\n",relayDetail.c_str());
      if(portal){Serial.printf("AP clients=%d captive DNS=%s phone routing=%s\n",(int)WiFi.softAPgetStationNum(),dnsOn?"active":"off",natOn?"on":"off");logSetup();}
      else Serial.println("Setup AP closed; send p to reopen.");
    }else if(cmd=='k'){
      Serial.print("Private TTY access key: ");Serial.println(keyHex);
    }
  }
  if(portal)http.handleClient();
  if(wantScan){wantScan=false;if(portal&&!joining&&!hasIP()&&!scanning){WiFi.scanDelete();int n=WiFi.scanNetworks(true,true);scanning=n==WIFI_SCAN_RUNNING||n>=0;note=scanning?"Scanning for networks...":"Scan failed; enter SSID manually.";}}
  if(scanning){int n=WiFi.scanComplete();if(n!=WIFI_SCAN_RUNNING){scanning=false;JsonDocument d;JsonArray a=d.to<JsonArray>();for(int i=0;i<n&&i<24;i++){String ssid=WiFi.SSID(i);if(!ssid.length())continue;JsonObject j=a.add<JsonObject>();j["ssid"]=ssid;j["rssi"]=WiFi.RSSI(i);j["open"]=WiFi.encryptionType(i)==WIFI_AUTH_OPEN;}scanResults="";serializeJson(d,scanResults);WiFi.scanDelete();note=n<0?"Scan failed; enter SSID manually.":"Scan complete. Select a network or enter SSID manually.";}}
  if(wantJoin){wantJoin=false;wantNat=wantStopNat=wantFinish=false;beginJoin();}
  if(wantStopNat){wantStopNat=false;localOnly();note="Phone routing stopped. Rejoin setup Wi-Fi to restore local DNS.";}
  if(wantNat){wantNat=false;if(natOn)natAt=millis();else enablePhoneNAT();}
  if(natOn&&millis()-natAt>=NAT_TIMEOUT){localOnly();note="Phone routing expired. Enable again if authorized and needed.";}
  if(!hasIP()){
    if(hadIP){hadIP=false;joinAt=millis();stopTunnel();if(portal)localOnly();note="Upstream Wi-Fi lost; retrying.";}
    if(joining&&millis()-joinAt>=JOIN_TIMEOUT){joining=false;WiFi.setAutoReconnect(false);WiFi.disconnect(false,false);if(!portal)startPortal(false);note="Could not join Wi-Fi. Check credentials and retry.";}
    wantVerify=false;wantFinish=false;delay(5);return;
  }
  if(!hadIP){hadIP=true;joining=true;esp_netif_t *sta=esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");if(sta)esp_netif_set_default_netif(sta);lastIPAt=millis();seenReady=false;lastReadyAt=lastIPAt;probeCode=0;lastProbe=0;lastNtp=0;note="DHCP successful; checking internet and TTY relay.";Serial.printf("Upstream DHCP IP=%s channel=%d\n",WiFi.localIP().toString().c_str(),(int)WiFi.channel());if(portal){fixSubnet();startDNS();logSetup();}}
  if(!relayReady){
    if(lastNtp==0||millis()-lastNtp>=30000){configTime(0,0,"time.cloudflare.com","pool.ntp.org");lastNtp=millis();}
    if(!saveFailed&&time(nullptr)>=1700000000){if(!tunnel)startTunnel();ws.poll();if(relayUpgradeAt&&!relayReady&&millis()-relayUpgradeAt>=15000){relayDiagnostic("Registration ACK timed out; retrying");relayUpgradeAt=0;ws.disconnect();}}
    if(!relayReady&&portal&&(wantVerify||!lastProbe||millis()-lastProbe>=PROBE_PERIOD))probeInternet();
    wantVerify=false;
    // Both initial failures and later portal expiration restore the setup AP.
    if(!portal&&millis()-lastReadyAt>=RELAY_TIMEOUT){if(startPortal(true))note="Relay unavailable. Check upstream network authorization, DNS, time or firewall. Phone routing is optional.";}
  }else ws.poll();
  if(relayReady){
    if(!seenReady){seenReady=true;lastReadyAt=millis();note="TTY ONLINE. Select Finish when ready; setup closes in 5 minutes.";if(natOn)localOnly();}
    if(candidate){
      if(prefs.putBytes("config",&pending,sizeof pending)==sizeof pending){cfg=pending;wipe(&pending,sizeof pending);candidate=false;saveFailed=false;lastReadyAt=millis();note="TTY ONLINE. Copy the key and select Finish. Setup closes in 5 minutes.";Serial.println("Configuration saved; setup stays available for 5 minutes or until Finish.");}
      else {saveFailed=true;note="Relay reachable but configuration could not be saved. Retry provisioning; hotspot stays open.";stopTunnel();}
    }
    if(relayReady&&!candidate&&!saveFailed)allowPeers=true;
    if(portal&&!candidate&&!saveFailed&&(wantFinish||millis()-lastReadyAt>=FINISH_GRACE))closePortal();
    if(!portal)lastReadyAt=millis();
  }else if(seenReady){seenReady=false;lastReadyAt=millis();}
  wantFinish=false;
  for(auto *p:peers)if(p&&p->id[0]&&p->stage<4&&millis()-p->last>90000)drop(*p);
  delay(2);
}
