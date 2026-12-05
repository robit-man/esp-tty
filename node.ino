/* TTY NODE / ESP32-C6 / single sketch
 * v22 / native STOMP, Centrifugo, optional HTTPS polling + native Nostr + independent broker transports / multi-network profiles + auto failover / 20-second boot setup window / TTY setup UI / SDK CA bundle / relay diagnostics / persistent captive detection / always-open recoverable setup / MAC-bound cryptographic identity / open initial setup AP / bounded native TCP setup server / heap-adaptive peers + flash roster / phone-assisted captive portal / Arduino ESP32 core 3.3.x or newer with NAPT, ArduinoJson 7.x, WebSockets by Markus Sattler (Links2004).
 * Select a partition scheme with LittleFS (the data partition may be labeled spiffs).
 * Identity: HMAC-SHA256(private NVS seed, domain || factory eFuse MAC).
 * Upgrade from v5 or earlier rotates the TTY key once.
 * First boot: serial 115200, join TTY-NODE-<12 hex MAC> (always open, including recovery), captive portal or 192.168.4.1.
 * Upstream captive portal: enable temporary phone routing, rejoin setup AP,
 * personally authorize via browser, then verify TTY registration. No auto-accept.
 * Remote: patched upstream TTY, raw 64 hex key; no Pointblank relay required.
 * Included public MQTT/NATS/Nostr endpoints are TEST ONLY; replace via build config for production.
 * TTY relay v1 + Noise NNpsk0 + minimal terminal v1, NOT an SSH server.
 * Chat history persists in two bounded LittleFS files. Active peer roster in /peers.json.
 * Session encryption keys remain RAM-only. No shell, no GPIO or LAN proxy.
 * Serial: p = restart setup AP; s = status; k = show the TTY access key privately.
 * Saved config: every boot opens setup for 20s; any AP station holds setup.
 * Leaving the AP for 5s or selecting Use saved settings resumes the saved network.
 * Up to 8 saved networks; visible SSIDs ranked by RSSI; retry when out of range.
 * Explicit Connect tests the candidate before saving; Save for later is unverified.
 * First-time setup stays open. Room access is global across profiles.
 * Setup closes on Finish or 5 min after confirmed relay registration/config save.
 * Prototype: compile and validate against hardware and current TTY frontend before deployment.
 */
#define TTY_TEXT 0 // generator enables for STOMP or Centrifugo
#define TTY_HTTP 0 // generator enables only for configured HTTPS routes
#include <WiFi.h>
#if TTY_HTTP
#include <WiFiClientSecure.h>
#endif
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
#include <mbedtls/error.h>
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
#include <miniz.h>

#if defined(__GNUC__) && __GNUC__ >= 12
#pragma GCC optimize("Oz")
#endif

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
static void serviceBootSetup();
static void cancelScan();
static void startSavedSearch();
static void waitSavedRetry();
static void rankSaved(const int16_t *score,uint8_t count,uint8_t *order);
static void serviceSavedSearch();
static void tryNextSaved();
static void resumeSaved();
static bool operatorHold();
static bool candidateDeparted();
static bool canManageProfiles();
static int profileIndex(const char *ssid);
static bool loadProfiles();
static void selectProfile(unsigned i);
static bool readWifi(String &ssid,String &password);
static void startTunnel();
static void serviceTransport();
static void brokerFeed(const uint8_t *data,size_t n);
static bool brokerPublish(const char *id,uint8_t kind,const uint8_t *data,size_t n);
static void brokerConnected();
static bool brokerSend(uint8_t *data,size_t n);
static bool mqttSend(uint8_t type,const uint8_t *body,size_t n);
static size_t mqttString(uint8_t *dst,const String &s);
static bool natsLine(const String &s);
static void mqttPacket(uint8_t type,const uint8_t *data,size_t n);
static void brokerReady();
#if TTY_TEXT
static bool textPublish(const String &topic,uint8_t kind,const uint8_t *data,size_t n);
static void textConnected();
static void textFeed(const uint8_t *data,size_t n);
#endif
#if TTY_HTTP
static bool pollRequest(const char *method,const char *id,const uint8_t *body,size_t n,bool read);
static void pollService();
static void pollStop();
#endif
static void brokerReceive(const uint8_t *data,size_t n);
static bool nostrTagged(const char *tag,const uint8_t *p,size_t n,uint8_t out[32]);
static bool nostrKey();
static bool nostrSign(const uint8_t msg[32],uint8_t sig[64]);
static bool nostrEvent(const String &topic,const uint8_t *data,size_t n,bool probe);
static void nostrConnected();
static void nostrFeed(const uint8_t *data,size_t n);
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

// Generated provider registry; shared with the patched TTY frontend.
enum RouteKind : uint8_t { MQTT_ROUTE, NATS_ROUTE, RELAY_ROUTE, NOSTR_ROUTE, STOMP_ROUTE, CENTRIFUGO_ROUTE, HTTP_ROUTE };
struct RouteConfig { RouteKind kind; const char *host; uint16_t port; const char *path; };
// BEGIN TTY MESH PROVIDERS (generated by configure.py)
static const RouteConfig ROUTES[]={
  {MQTT_ROUTE,"broker.emqx.io",8084,"/mqtt"},
  {NATS_ROUTE,"demo.nats.io",8443,"/"},
  {MQTT_ROUTE,"broker.hivemq.com",8884,"/mqtt"},
  {NOSTR_ROUTE,"relay.nostr.net",443,"/"},
  {MQTT_ROUTE,"mqtt.eclipseprojects.io",443,"/mqtt"},
  {NOSTR_ROUTE,"nos.lol",443,"/"},
  {MQTT_ROUTE,"test.mosquitto.org",8081,"/"},
  {NOSTR_ROUTE,"relay.damus.io",443,"/"},
  {MQTT_ROUTE,"broker.connectmq.com",8084,"/mqtt"},
};
// END TTY MESH PROVIDERS
static constexpr unsigned ROUTE_COUNT=sizeof(ROUTES)/sizeof(ROUTES[0]);
static unsigned routeIndex=0;
static String routeCacheId;
static uint32_t routeBlockedUntil[ROUTE_COUNT]{};
static uint32_t routeAt=0,routeRetryAt=0,brokerPingAt=0;
static bool routeFailed=false,routeRetry=false,brokerPingPending=false;
static uint8_t brokerStage=0;
static size_t brokerUsed=0;
static uint8_t brokerInput[4096];
static const char *OLD="/chat.old", *LOG="/chat.log";
static constexpr unsigned PEERS=32, LINE=205, RECORDS=256, REPLAY=32, FRAME=2048;
static constexpr size_t HEAP_RESERVE=48*1024, LARGE_BLOCK_RESERVE=16*1024;
static constexpr uint32_t ROSTER_DELAY=5000;
static constexpr uint32_t ITER=100000, CFG_MAGIC=0x54545931;
// The default is the SDK trust store. A generated sketch can link a smaller
// operator-supplied store through the same symbols. Both are read from flash.
// TTY CA BUNDLE OVERRIDE (generated by configure.py)
extern const uint8_t ttyCABundleStart[] asm("_binary_x509_crt_bundle_start");
extern const uint8_t ttyCABundleEnd[] asm("_binary_x509_crt_bundle_end");

// Retain the legacy layout for in-place migration and the active room config.
struct Config { uint32_t magic; char ssid[33], wifi[65]; uint8_t locked, salt[16], verifier[32]; } cfg{};
static constexpr uint8_t MAX_PROFILES=8;
static constexpr uint32_t PROFILES_MAGIC=0x54545031;
struct WifiProfile { char ssid[33], wifi[65]; };
struct ProfileStore {
  uint32_t magic; uint8_t count, locked, salt[16], verifier[32];
  WifiProfile entries[MAX_PROFILES];
};
static ProfileStore profiles{};
static bool commitProfile(const Config &c);
static bool persistProfiles(const ProfileStore &next);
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
  void sendBytes(int code, const char *type, const uint8_t *body, size_t len) {
    respond(code,type,reinterpret_cast<const char *>(body),len);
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
  Route routes[11]{};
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
      case 503:return "Service Unavailable";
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
String keyHex, address, headers, path, apName, csrf, meshTopic;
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
static String routeIdentity(unsigned index){
  const auto &r=ROUTES[index];
  return digestHex(String((unsigned)r.kind)+":"+r.host+":"+String(r.port)+":"+r.path);
}
static void restoreRoute(){
  routeCacheId=prefs.getString("last-route","");
  if(routeCacheId.length()!=64)return;
  for(unsigned i=0;i<ROUTE_COUNT;i++)if(routeIdentity(i)==routeCacheId){routeIndex=i;break;}
}
static void rememberRoute(){
  String id=routeIdentity(routeIndex);
  if(id!=routeCacheId&&id.length()==64&&prefs.putString("last-route",id)==id.length())routeCacheId=id;
}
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
  meshTopic="tty.esp.v1."+lookup;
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
  if(notify&&id[0]&&ws.isConnected()){
    if(ROUTES[routeIndex].kind==RELAY_ROUTE){String s="{\"type\":\"close\",\"id\":\""+String(id)+"\"}";ws.sendTXT(s);}
    else brokerPublish(id,2,nullptr,0);
  }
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
static bool wire(Peer &p,const uint8_t *data,size_t n){
  if(n>FRAME+16)return false;
  if(ROUTES[routeIndex].kind!=RELAY_ROUTE)return brokerPublish(p.id,1,data,n);
  static uint8_t buf[32+FRAME+16];memcpy(buf,p.id,32);memcpy(buf+32,data,n);return ws.sendBIN(buf,n+32);
}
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
  p.lastPost=millis();char msg[250];time_t t=time(nullptr);struct tm tm{};gmtime_r(&t,&tm);char stamp[10];snprintf(stamp,sizeof stamp,"%02d:%02d",tm.tm_hour,tm.tm_min);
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

// NIP-01 ephemeral event transport. Independent random signing key, never the Noise PSK.
// BIP340 signing via mbedTLS secp256k1 with fresh auxiliary randomness per event.
static uint8_t nostrSecret[32],nostrPub[32];
static String nostrProbe;
static char nostrSeen[16][65]{};static unsigned nostrSeenAt=0;
static constexpr unsigned NOSTR_KIND=25081;
static bool nostrTagged(const char *tag,const uint8_t *p,size_t n,uint8_t out[32]){
  uint8_t t[32],buf[160];if(n>96||!hash(tag,strlen(tag),t))return false;
  memcpy(buf,t,32);memcpy(buf+32,t,32);memcpy(buf+64,p,n);
  bool ok=hash(buf,64+n,out);wipe(buf,sizeof buf);wipe(t,sizeof t);return ok;
}
static bool nostrKey(){
  mbedtls_ecp_group g;mbedtls_ecp_point q;mbedtls_mpi d;
  mbedtls_ecp_group_init(&g);mbedtls_ecp_point_init(&q);mbedtls_mpi_init(&d);
  uint8_t p[65];size_t len=0;int rc=mbedtls_ecp_group_load(&g,MBEDTLS_ECP_DP_SECP256K1);
  if(!rc)rc=mbedtls_ecp_gen_keypair(&g,&d,&q,rng,nullptr);
  if(!rc)rc=mbedtls_ecp_point_write_binary(&g,&q,MBEDTLS_ECP_PF_UNCOMPRESSED,&len,p,sizeof p);
  if(!rc&&len!=65)rc=-1;
  if(!rc&&(p[64]&1))rc=mbedtls_mpi_sub_mpi(&d,&g.N,&d);
  if(!rc)rc=mbedtls_mpi_write_binary(&d,nostrSecret,32);
  if(!rc)memcpy(nostrPub,p+1,32);
  mbedtls_mpi_free(&d);mbedtls_ecp_point_free(&q);mbedtls_ecp_group_free(&g);wipe(p,sizeof p);
  return !rc;
}
static bool nostrSign(const uint8_t msg[32],uint8_t sig[64]){
  mbedtls_ecp_group g;mbedtls_ecp_point q;mbedtls_mpi d,k,e,s;
  mbedtls_ecp_group_init(&g);mbedtls_ecp_point_init(&q);
  mbedtls_mpi_init(&d);mbedtls_mpi_init(&k);mbedtls_mpi_init(&e);mbedtls_mpi_init(&s);
  uint8_t buf[96],aux[32],digest[32],p[65];size_t len=0;
  rng(nullptr,aux,32);
  int rc=mbedtls_ecp_group_load(&g,MBEDTLS_ECP_DP_SECP256K1);
  if(!rc)rc=mbedtls_mpi_read_binary(&d,nostrSecret,32);
  if(!rc&&!nostrTagged("BIP0340/aux",aux,32,digest))rc=-1;
  if(!rc){for(unsigned i=0;i<32;i++)buf[i]=nostrSecret[i]^digest[i];memcpy(buf+32,nostrPub,32);memcpy(buf+64,msg,32);if(!nostrTagged("BIP0340/nonce",buf,96,digest))rc=-1;}
  if(!rc)rc=mbedtls_mpi_read_binary(&k,digest,32);
  if(!rc)rc=mbedtls_mpi_mod_mpi(&k,&k,&g.N);
  if(!rc&&mbedtls_mpi_cmp_int(&k,0)==0)rc=-1;
  if(!rc)rc=mbedtls_ecp_mul(&g,&q,&k,&g.G,rng,nullptr);
  if(!rc)rc=mbedtls_ecp_point_write_binary(&g,&q,MBEDTLS_ECP_PF_UNCOMPRESSED,&len,p,sizeof p);
  if(!rc&&len!=65)rc=-1;
  if(!rc&&(p[64]&1))rc=mbedtls_mpi_sub_mpi(&k,&g.N,&k);
  if(!rc){memcpy(sig,p+1,32);memcpy(buf,sig,32);memcpy(buf+32,nostrPub,32);memcpy(buf+64,msg,32);if(!nostrTagged("BIP0340/challenge",buf,96,digest))rc=-1;}
  if(!rc)rc=mbedtls_mpi_read_binary(&e,digest,32);
  if(!rc)rc=mbedtls_mpi_mod_mpi(&e,&e,&g.N);
  if(!rc)rc=mbedtls_mpi_mul_mpi(&s,&e,&d);
  if(!rc)rc=mbedtls_mpi_add_mpi(&s,&s,&k);
  if(!rc)rc=mbedtls_mpi_mod_mpi(&s,&s,&g.N);
  if(!rc)rc=mbedtls_mpi_write_binary(&s,sig+32,32);
  mbedtls_mpi_free(&s);mbedtls_mpi_free(&e);mbedtls_mpi_free(&k);mbedtls_mpi_free(&d);
  mbedtls_ecp_point_free(&q);mbedtls_ecp_group_free(&g);
  wipe(buf,sizeof buf);wipe(aux,sizeof aux);wipe(digest,sizeof digest);wipe(p,sizeof p);
  if(rc)wipe(sig,64);return !rc;
}
static bool nostrEvent(const String &topic,const uint8_t *data,size_t n,bool probe){
  if(n>FRAME+17)return false;
  // Strictly base64 and ASCII topic, so the canonical NIP-01 JSON needs no escaping.
  static uint8_t b64[2800];size_t len=0;
  if(mbedtls_base64_encode(b64,sizeof b64,&len,data,n))return false;b64[len]=0;
  String pub=hex(nostrPub,32),ts=String((unsigned long)time(nullptr)),kind=String(NOSTR_KIND);
  String tags="[[\"t\",\""+topic+"\"]]",content=(const char*)b64;
  String canonical="[0,\""+pub+"\","+ts+","+kind+","+tags+",\""+content+"\"]";
  uint8_t id[32],sig[64];if(!hash(canonical.c_str(),canonical.length(),id)||!nostrSign(id,sig))return false;
  String eventId=hex(id,32);if(probe)nostrProbe=eventId;
  String event="[\"EVENT\",{\"id\":\""+eventId+"\",\"pubkey\":\""+pub+"\",\"created_at\":"+ts+",\"kind\":"+kind+",\"tags\":"+tags+",\"content\":\""+content+"\",\"sig\":\""+hex(sig,64)+"\"}]";
  wipe(sig,sizeof sig);return ws.sendTXT(event);
}
static void nostrConnected(){
  nostrProbe="";memset(nostrSeen,0,sizeof nostrSeen);nostrSeenAt=0;wipe(nostrSecret,32);
  if(!nostrKey()){relayDiagnostic("Nostr unavailable: secp256k1 not supported");routeFailed=true;return;}
  String req="[\"REQ\",\"tty\",{\"kinds\":["+String(NOSTR_KIND)+"],\"#t\":[\""+meshTopic+".in\"],\"limit\":0,\"since\":"+String((unsigned long)time(nullptr)-5)+"}]";
  brokerStage=1;if(!ws.sendTXT(req))routeFailed=true;
}
static void nostrFeed(const uint8_t *data,size_t n){
  if(n>4096)return;JsonDocument doc;
  if(deserializeJson(doc,data,n,DeserializationOption::NestingLimit(6)))return;
  const char *type=doc[0]|"";
  if(!strcmp(type,"EOSE")&&brokerStage==1&&!strcmp(doc[1]|"","tty")){
    brokerStage=2;uint8_t probe[16];rng(nullptr,probe,sizeof probe);
    if(!nostrEvent(meshTopic+".probe",probe,sizeof probe,true))routeFailed=true;
  }else if(!strcmp(type,"OK")){
    if(!doc[2].is<bool>())return;
    if(!doc[2].as<bool>()){relayDiagnostic("Nostr relay rejected an event; pausing this route");routeBlockedUntil[routeIndex]=millis()+900000;routeFailed=true;return;}
    if(brokerStage==2&&nostrProbe==String(doc[1]|""))brokerReady();
  }else if(!strcmp(type,"CLOSED")||!strcmp(type,"AUTH")){
    relayDiagnostic("Nostr relay requires unsupported policy/authentication");routeBlockedUntil[routeIndex]=millis()+900000;routeFailed=true;
  }else if(!strcmp(type,"EVENT")&&brokerStage==3&&!strcmp(doc[1]|"","tty")){
    JsonObject e=doc[2].as<JsonObject>();if(e["kind"].as<unsigned>()!=NOSTR_KIND)return;
    unsigned long ts=e["created_at"].as<unsigned long>(),now=time(nullptr);
    if(ts+120<now||ts>now+120)return;
    bool matched=false;String target=meshTopic+".in";
    for(JsonArray tag:e["tags"].as<JsonArray>()){if(!strcmp(tag[0]|"","t")&&target==String(tag[1]|""))matched=true;}
    if(!matched)return;
    const char *eid=e["id"]|"";if(strlen(eid)!=64||strspn(eid,"0123456789abcdef")!=64)return;
    for(unsigned i=0;i<16;i++)if(!strcmp(nostrSeen[i],eid))return;
    const char *b=e["content"]|"";size_t l=strlen(b),out=0;
    static uint8_t decoded[33+FRAME+16];
    if(l>2800||mbedtls_base64_decode(decoded,sizeof decoded,&out,(const uint8_t*)b,l))return;
    // Ignore unauthenticated close signaling; authenticated Noise bye or idle expiry closes peers.
    if(out>=33&&decoded[32]==1){strcpy(nostrSeen[nostrSeenAt++%16],eid);brokerReceive(decoded,out);}
  }
}

#if TTY_TEXT
// STOMP 1.2 and Centrifugo JSON adapters. Base64 text avoids embedded NULs.
static bool textPublish(const String &topic,uint8_t kind,const uint8_t *data,size_t n){
  static uint8_t raw[FRAME+17],out[2800];
  if(n>FRAME+16)return false;raw[0]=kind;if(n)memcpy(raw+1,data,n);
  size_t len=0;if(mbedtls_base64_encode(out,sizeof out,&len,raw,n+1)||len>=sizeof out)return false;out[len]=0;
  if(ROUTES[routeIndex].kind==STOMP_ROUTE){
    String h="SEND\ndestination:/topic/"+topic+"\ncontent-type:text/plain\ncontent-length:"+String((unsigned)len)+"\n\n";
    h+=(const char*)out;return ws.sendTXT((uint8_t*)h.c_str(),h.length()+1);
  }
  static unsigned seq=3;String msg="{\"id\":"+String(seq++)+",\"publish\":{\"channel\":\""+topic+"\",\"data\":{\"b\":\""+String((char*)out)+"\"}}}";
  return ws.sendTXT(msg);
}
static void textConnected(){
  brokerUsed=0;brokerStage=1;
  if(ROUTES[routeIndex].kind==STOMP_ROUTE){
    const char *msg="STOMP\naccept-version:1.2\nhost:/\nheart-beat:0,0\n\n";
    if(!ws.sendTXT((uint8_t*)msg,strlen(msg)+1))routeFailed=true;
  }else if(!ws.sendTXT("{\"id\":1,\"connect\":{}}"))routeFailed=true;
}
static void textDecode(const char *b,size_t len){
  static uint8_t raw[33+FRAME+16];size_t n=0;
  if(len>2800||mbedtls_base64_decode(raw,sizeof raw,&n,(const uint8_t*)b,len))return;
  brokerReceive(raw,n);
}
static void stompFrame(char *s,size_t n){
  char *body=strstr(s,"\n\n");if(!body)return;
  *body=0;body+=2;
  if(!strncmp(s,"CONNECTED\n",10)&&brokerStage==1){
    String msg="SUBSCRIBE\nid:tty\ndestination:/topic/"+meshTopic+".in\nack:auto\nreceipt:tty\n\n";
    brokerStage=2;if(!ws.sendTXT((uint8_t*)msg.c_str(),msg.length()+1))routeFailed=true;
  }else if(!strncmp(s,"RECEIPT\n",8)&&brokerStage==2&&strstr(s,"\nreceipt-id:tty"))brokerReady();
  else if(!strncmp(s,"ERROR",5))routeFailed=true;
  else if(!strncmp(s,"MESSAGE\n",8)&&brokerStage==3){
    String dest="\ndestination:/topic/"+meshTopic+".in";
    char *at=strstr(s,dest.c_str());
    if(at&&(at[dest.length()]=='\n'||at[dest.length()]==0))textDecode(body,n-(body-s));
  }
}
static void centrifugoFrame(const char *s,size_t n){
  JsonDocument doc;if(deserializeJson(doc,s,n,DeserializationOption::NestingLimit(8)))return;
  if(doc.size()==0){if(!ws.sendTXT("{}"))routeFailed=true;return;}
  if(!doc["error"].isNull()){routeFailed=true;return;}
  unsigned id=doc["id"]|0;
  if(id==1&&brokerStage==1&&!doc["connect"].isNull()){
    brokerStage=2;String sub="{\"id\":2,\"subscribe\":{\"channel\":\""+meshTopic+".in\"}}";if(!ws.sendTXT(sub))routeFailed=true;
  }else if(id==2&&brokerStage==2&&!doc["subscribe"].isNull())brokerReady();
  else if(brokerStage==3&&String(doc["push"]["channel"]|"")==meshTopic+".in"){
    const char *b=doc["push"]["pub"]["data"]["b"]|"";textDecode(b,strlen(b));
  }else if(!doc["push"]["disconnect"].isNull()||!doc["push"]["unsubscribe"].isNull())routeFailed=true;
}
static void textFeed(const uint8_t *data,size_t n){
  if(n>sizeof brokerInput-brokerUsed-1){routeFailed=true;return;}
  memcpy(brokerInput+brokerUsed,data,n);brokerUsed+=n;
  if(ROUTES[routeIndex].kind==STOMP_ROUTE){
    while(brokerUsed){
      if(brokerInput[0]=='\n'||brokerInput[0]=='\r'){--brokerUsed;memmove(brokerInput,brokerInput+1,brokerUsed);continue;}
      uint8_t *end=(uint8_t*)memchr(brokerInput,0,brokerUsed);if(!end)return;
      size_t len=end-brokerInput;size_t w=0;for(size_t j=0;j<len;j++)if(brokerInput[j]!='\r')brokerInput[w++]=brokerInput[j];brokerInput[w]=0;stompFrame((char*)brokerInput,w);
      brokerUsed-=len+1;memmove(brokerInput,end+1,brokerUsed);
    }
  }else{
    // JSON messages are newline-separated within each complete WebSocket message.
    size_t start=0;brokerInput[brokerUsed]=0;
    for(size_t i=0;i<=brokerUsed;i++)if(i==brokerUsed||brokerInput[i]=='\n'){
      if(i>start)centrifugoFrame((char*)brokerInput+start,i-start);start=i+1;
    }
    brokerUsed=0;
  }
}
#endif
#if TTY_HTTP
static WiFiClientSecure pollTLS;
static uint32_t pollAt=0;
static void pollStop(){pollTLS.stop();}

static bool pollReadLine(char *line, size_t capacity, size_t &headersLeft, uint32_t started){
  size_t used=0;
  bool cr=false;
  while(headersLeft && millis()-started<2500){
    int c=pollTLS.read();
    if(c<0){if(!pollTLS.connected())return false;delay(1);continue;}
    --headersLeft;
    if(cr){
      if(c!='\n')return false;
      line[used]=0;
      return true;
    }
    if(c=='\r')cr=true;
    else{
      if((c<32 && c!='\t') || c==127 || used+1>=capacity)return false;
      line[used++]=(char)c;
    }
  }
  return false;
}

static bool pollRequest(const char *method,const char *id,const uint8_t *body,size_t n,bool read){
  const auto &r=ROUTES[routeIndex];
  if(!pollTLS.connected() && !pollTLS.connect(r.host,r.port,2500))return false;
  auto fail=[](){pollTLS.stop();return false;};
  String path=r.path;
  if(path.endsWith("/"))path.remove(path.length()-1);
  String header=String(method)+" "+path+"/v1/mesh/"+meshTopic+"/"+id+" HTTP/1.1\r\nHost: "+r.host;
  if(r.port!=443)header+=":"+String(r.port);
  header+="\r\nConnection: keep-alive\r\nContent-Type: application/octet-stream\r\nContent-Length: "+String(n)+"\r\n\r\n";
  if(pollTLS.write((const uint8_t*)header.c_str(),header.length())!=header.length()||
      (n && pollTLS.write(body,n)!=n))return fail();

  char line[384];
  size_t headersLeft=4096, length=0;
  const uint32_t started=millis();
  if(!pollReadLine(line,sizeof line,headersLeft,started) ||
      (strncmp(line,"HTTP/1.1 200",12) && strncmp(line,"HTTP/1.0 200",12)) ||
      (line[12] && line[12]!=' '))return fail();
  bool close=line[7]=='0', haveLength=false;
  while(true){
    if(!pollReadLine(line,sizeof line,headersLeft,started))return fail();
    if(!line[0])break;
    char *value=strchr(line,':');
    if(!value)return fail();
    *value++=0;
    while(*value==' ' || *value=='\t')++value;
    char *end=value+strlen(value);
    while(end>value && (end[-1]==' ' || end[-1]=='\t'))*--end=0;
    if(!strcasecmp(line,"Content-Length")){
      if(haveLength || !*value)return fail();
      haveLength=true;
      for(;*value;++value){
        if(*value<'0'||*value>'9')return fail();
        length=length*10+(*value-'0');
        if(length>33+FRAME+16)return fail();
      }
    }else if(!strcasecmp(line,"Transfer-Encoding") && strcasecmp(value,"identity"))return fail();
    else if(!strcasecmp(line,"Connection") && !strcasecmp(value,"close"))close=true;
  }
  if(!haveLength || (!read && length))return fail();

  // Copy out before processing; Noise response may publish through another request.
  static uint8_t incoming[33+FRAME+16];
  for(size_t offset=0;offset<length;){
    if(millis()-started>=2500)return fail();
    int count=pollTLS.read(incoming+offset,length-offset);
    if(count>0)offset+=count;
    else{if(!pollTLS.connected())return fail();delay(1);}
  }
  if(close)pollTLS.stop();
  if(length)brokerReceive(incoming,length);
  return true;
}
static void pollService(){
  if(!relayReady){if(pollRequest("PUT","node",nullptr,0,false))brokerReady();else routeFailed=true;return;}
  if((uint32_t)(millis()-pollAt)<350)return;pollAt=millis();
  if(!pollRequest("GET","node",nullptr,0,true))routeFailed=true;
}
#endif

// Direct broker transport. MQTT 3.1.1 QoS 0 and NATS core, over TLS WebSocket.
// No retain, persistence or plaintext credentials/messages are sent to brokers.
static bool brokerSend(uint8_t *data,size_t n){return ws.isConnected()&&ws.sendBIN(data,n);}
static bool mqttSend(uint8_t type,const uint8_t *body,size_t n){
  static uint8_t packet[FRAME+256];if(n>sizeof packet-5)return false;
  size_t p=0;packet[p++]=type;size_t left=n;
  do{uint8_t d=left%128;left/=128;packet[p++]=d|(left?128:0);}while(left);
  if(n)memcpy(packet+p,body,n);return brokerSend(packet,p+n);
}
static size_t mqttString(uint8_t *dst,const String &s){
  size_t n=s.length();dst[0]=n>>8;dst[1]=n;memcpy(dst+2,s.c_str(),n);return n+2;
}
static bool natsLine(const String &s){return brokerSend((uint8_t*)s.c_str(),s.length());}
static bool brokerPublish(const char *id,uint8_t kind,const uint8_t *data,size_t n){
  if(!relayReady||n>FRAME+16||!validId(id))return false;
  const String topic=meshTopic+".out."+id;
  static uint8_t body[FRAME+224];size_t p=0;
#if TTY_TEXT
  if(ROUTES[routeIndex].kind==STOMP_ROUTE||ROUTES[routeIndex].kind==CENTRIFUGO_ROUTE)return textPublish(topic,kind,data,n);
#endif
#if TTY_HTTP
  if(ROUTES[routeIndex].kind==HTTP_ROUTE){
    // Node messages carry destination ID in the HTTP body; server strips it.
    memcpy(body,id,32);body[32]=kind;if(n)memcpy(body+33,data,n);
    return pollRequest("POST","node",body,n+33,false);
  }
#endif
  if(ROUTES[routeIndex].kind==NOSTR_ROUTE){
    if(kind==2)return true;body[0]=kind;if(n)memcpy(body+1,data,n);return nostrEvent(topic,body,n+1,false);
  }
  if(ROUTES[routeIndex].kind==MQTT_ROUTE){
    p=mqttString(body,topic);body[p++]=kind;if(n)memcpy(body+p,data,n);
    return mqttSend(0x30,body,p+n);
  }
  String line="PUB "+topic+" "+String(n+1)+"\r\n";
  p=line.length();if(p+n+3>sizeof body)return false;
  memcpy(body,line.c_str(),p);body[p++]=kind;if(n)memcpy(body+p,data,n);p+=n;
  body[p++]='\r';body[p++]='\n';return brokerSend(body,p);
}
static void brokerReceive(const uint8_t *data,size_t n){
  if(!relayReady||!allowPeers||n<33||n>33+FRAME+16)return;
  char id[33];memcpy(id,data,32);id[32]=0;if(!validId(id))return;
  Peer *p=findPeer(id);uint8_t kind=data[32];data+=33;n-=33;
  if(kind==2&&n==0){if(p)drop(*p,false);return;}
  if(kind!=1||n<17)return;
  if(!p){
    if(n!=48)return;
    // Bound unauthenticated handshake work; a public broker can always disrupt service.
    static uint32_t lastOpen=0;static unsigned burst=0;
    if(millis()-lastOpen>=1000){lastOpen=millis();burst=0;}if(burst++>=4)return;
    p=allocatePeer();if(!p)return;strcpy(p->id,id);p->stage=1;p->last=millis();
  }
  static uint8_t frame[32+FRAME+16];memcpy(frame,id,32);memcpy(frame+32,data,n);
  onFrame(frame,32+n);
}
static void brokerReady(){
  brokerStage=3;relayReady=true;relayUpgradeAt=0;brokerPingAt=millis();brokerPingPending=false;
  relayDiagnostic("ONLINE via "+String(ROUTES[routeIndex].host));
}
static void brokerConnected(){
  brokerUsed=0;brokerStage=0;brokerPingPending=false;brokerPingAt=millis();
  if(ROUTES[routeIndex].kind==NOSTR_ROUTE){nostrConnected();return;}
#if TTY_TEXT
  if(ROUTES[routeIndex].kind==STOMP_ROUTE||ROUTES[routeIndex].kind==CENTRIFUGO_ROUTE){textConnected();return;}
#endif
  if(ROUTES[routeIndex].kind==MQTT_ROUTE){
    uint8_t body[40]={0,4,'M','Q','T','T',4,2,0,20};
    String id="ett-"+randomHex(8);size_t p=10;p+=mqttString(body+p,id);
    if(!mqttSend(0x10,body,p))routeFailed=true;
    brokerStage=1;
  } // NATS sends INFO first.
}
static void mqttPacket(uint8_t type,const uint8_t *data,size_t n){
  if(type==0x20&&brokerStage==1){
    if(n!=2||data[0]!=0||data[1]!=0){routeFailed=true;return;}
    uint8_t body[112]={0,1};size_t p=2;p+=mqttString(body+p,meshTopic+".in");body[p++]=0;
    brokerStage=2;if(!mqttSend(0x82,body,p))routeFailed=true;return;
  }
  if(type==0x90&&brokerStage==2){
    if(n!=3||data[0]!=0||data[1]!=1||data[2]!=0){routeFailed=true;return;}
    brokerReady();return;
  }
  if(type==0xd0&&n==0){brokerPingPending=false;return;}
  // QoS 0, non-retained live traffic only; never replay old handshake packets.
  if(type==0x30&&brokerStage==3&&n>=2){
    size_t t=(size_t(data[0])<<8)|data[1];const String topic=meshTopic+".in";
    if(t!=topic.length()||n<2+t||memcmp(data+2,topic.c_str(),t))return;
    brokerReceive(data+2+t,n-2-t);return;
  }
}
static void brokerFeed(const uint8_t *data,size_t n){
  if(n>sizeof brokerInput-brokerUsed){routeFailed=true;return;}
  memcpy(brokerInput+brokerUsed,data,n);brokerUsed+=n;
  while(brokerUsed&&!routeFailed){
    size_t consumed=0;
    if(ROUTES[routeIndex].kind==MQTT_ROUTE){
      if(brokerUsed<2)return;size_t p=1,len=0,mul=1;unsigned digits=0;uint8_t b;
      do{if(p>=brokerUsed)return;b=brokerInput[p++];len+=(b&127)*mul;mul*=128;if(++digits>4||len>sizeof brokerInput-5){routeFailed=true;return;}}while(b&128);
      if(brokerUsed<p+len)return;
      mqttPacket(brokerInput[0],brokerInput+p,len);consumed=p+len;
    }else{
      size_t e=0;while(e+1<brokerUsed&&(brokerInput[e]!='\r'||brokerInput[e+1]!='\n'))e++;
      if(e+1>=brokerUsed){if(brokerUsed>2048)routeFailed=true;return;}
      if(e>2048){routeFailed=true;return;}
      static char line[2049];memcpy(line,brokerInput,e);line[e]=0;consumed=e+2;
      if(!strncmp(line,"INFO ",5)&&brokerStage==0){
        brokerStage=2;
        if(!natsLine("CONNECT {\"verbose\":false,\"pedantic\":false,\"lang\":\"esp\",\"version\":\"1\",\"protocol\":1,\"echo\":false}\r\nSUB "+meshTopic+".in 1\r\nPING\r\n"))routeFailed=true;
      }else if(!strcmp(line,"PING")){if(!natsLine("PONG\r\n"))routeFailed=true;}
      else if(!strcmp(line,"PONG")){if(brokerStage==2)brokerReady();brokerPingPending=false;}
      else if(!strncmp(line,"-ERR",4)){routeFailed=true;}
      else if(!strncmp(line,"MSG ",4)){
        char subject[128];unsigned sid=0,size=0;char extra;
        if(sscanf(line,"MSG %127s %u %u %c",subject,&sid,&size,&extra)!=3||sid!=1||size>33+FRAME+16){routeFailed=true;return;}
        if(brokerUsed<consumed+size+2)return;
        if(brokerInput[consumed+size]!='\r'||brokerInput[consumed+size+1]!='\n'){routeFailed=true;return;}
        if(String(subject)==meshTopic+".in")brokerReceive(brokerInput+consumed,size);
        consumed+=size+2;
      }
    }
    if(consumed>brokerUsed){routeFailed=true;return;}
    brokerUsed-=consumed;memmove(brokerInput,brokerInput+consumed,brokerUsed);
  }
}
static void event(WStype_t t,uint8_t *data,size_t n){
  if(t==WStype_DISCONNECTED){
    if(relayReady||brokerStage)routeFailed=true;
    brokerStage=0;brokerUsed=0;relayUpgradeAt=0;relayReady=false;allowPeers=false;clearPeers();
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
  if(t==WStype_CONNECTED){
    relayUpgradeAt=millis();relayDiagnostic("WebSocket connected; waiting for provider ACK");relayReady=false;allowPeers=false;clearPeers();
    if(ROUTES[routeIndex].kind!=RELAY_ROUTE)brokerConnected();return;
  }
  if(ROUTES[routeIndex].kind==NOSTR_ROUTE){
    if(t==WStype_TEXT)nostrFeed(data,n);else if(t==WStype_FRAGMENT_TEXT_START||t==WStype_FRAGMENT||t==WStype_FRAGMENT_FIN)routeFailed=true;return;
  }
#if TTY_TEXT
  if(ROUTES[routeIndex].kind==STOMP_ROUTE||ROUTES[routeIndex].kind==CENTRIFUGO_ROUTE){
    if(t==WStype_TEXT||t==WStype_BIN|| (ROUTES[routeIndex].kind==STOMP_ROUTE&&(t==WStype_FRAGMENT_TEXT_START||t==WStype_FRAGMENT_BIN_START||t==WStype_FRAGMENT||t==WStype_FRAGMENT_FIN)))textFeed(data,n);
    else if(t==WStype_FRAGMENT_TEXT_START||t==WStype_FRAGMENT||t==WStype_FRAGMENT_FIN)routeFailed=true;return;
  }
#endif
  if(ROUTES[routeIndex].kind!=RELAY_ROUTE){
    if(t==WStype_BIN||t==WStype_TEXT||t==WStype_FRAGMENT_BIN_START||t==WStype_FRAGMENT_TEXT_START||t==WStype_FRAGMENT||t==WStype_FRAGMENT_FIN)brokerFeed(data,n);
    return;
  }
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
static constexpr uint32_t JOIN_TIMEOUT=45000, RELAY_TIMEOUT=60000+15000*ROUTE_COUNT,
  NAT_TIMEOUT=600000, FINISH_GRACE=300000, PROBE_PERIOD=20000;
static constexpr uint32_t BOOT_WINDOW=20000, BOOT_LEAVE_GRACE=5000;
static constexpr uint32_t AUTO_JOIN_TIMEOUT=20000, AUTO_RETRY=15000, AUTO_SCAN_TIMEOUT=15000;
static bool autoManaged=false, autoScanning=false, autoWaiting=false;
static uint32_t autoAt=0, candidateEmptyAt=0;
static bool candidateEmpty=false;
static uint8_t autoOrder[MAX_PROFILES]{}, autoCount=0, autoCursor=0;
static bool bootWindow=false, bootHeld=false, bootEmpty=false, wantResume=false;
static uint32_t bootStarted=0, bootEmptyAt=0;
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
static bool configured(){return profiles.magic==PROFILES_MAGIC&&profiles.count>0&&profiles.count<=MAX_PROFILES;}
static int profileIndex(const char *ssid){
  for(unsigned i=0;i<profiles.count;i++)if(!strcmp(profiles.entries[i].ssid,ssid))return (int)i;
  return -1;
}
static void selectProfile(unsigned i){
  if(i>=profiles.count)return;
  cfg.magic=CFG_MAGIC;cfg.locked=profiles.locked;
  memcpy(cfg.salt,profiles.salt,sizeof cfg.salt);memcpy(cfg.verifier,profiles.verifier,sizeof cfg.verifier);
  memcpy(cfg.ssid,profiles.entries[i].ssid,sizeof cfg.ssid);memcpy(cfg.wifi,profiles.entries[i].wifi,sizeof cfg.wifi);
}
static bool loadProfiles(){
  const size_t n=prefs.getBytesLength("wifi-profiles");
  if(n){
    if(n!=sizeof profiles||prefs.getBytes("wifi-profiles",&profiles,sizeof profiles)!=sizeof profiles||
       profiles.magic!=PROFILES_MAGIC||!profiles.count||profiles.count>MAX_PROFILES||profiles.locked>1){
      wipe(&profiles,sizeof profiles);return false;
    }
    for(unsigned i=0;i<profiles.count;i++){
      const auto &p=profiles.entries[i];
      if(!p.ssid[0]||!memchr(p.ssid,0,sizeof p.ssid)||!memchr(p.wifi,0,sizeof p.wifi)){
        wipe(&profiles,sizeof profiles);return false;
      }
      for(unsigned j=0;j<i;j++)if(!strcmp(p.ssid,profiles.entries[j].ssid)){wipe(&profiles,sizeof profiles);return false;}
    }
    selectProfile(0);return true;
  }
  // Older firmware stored one Wi-Fi and room settings in "config".
  if(prefs.getBytesLength("config")!=sizeof cfg||prefs.getBytes("config",&cfg,sizeof cfg)!=sizeof cfg||
     cfg.magic!=CFG_MAGIC||!cfg.ssid[0]||cfg.locked>1){
    wipe(&cfg,sizeof cfg);return false;
  }
  cfg.ssid[32]=0;cfg.wifi[64]=0;
  profiles.magic=PROFILES_MAGIC;profiles.count=1;profiles.locked=cfg.locked;
  memcpy(profiles.salt,cfg.salt,sizeof cfg.salt);memcpy(profiles.verifier,cfg.verifier,sizeof cfg.verifier);
  memcpy(profiles.entries[0].ssid,cfg.ssid,sizeof cfg.ssid);memcpy(profiles.entries[0].wifi,cfg.wifi,sizeof cfg.wifi);
  // Preserve original NVS blob; the next profile mutation writes the new format.
  Serial.println("Legacy Wi-Fi configuration migrated in memory.");
  return true;
}
static bool persistProfiles(const ProfileStore &next){
  if(prefs.putBytes("wifi-profiles",&next,sizeof next)!=sizeof next)return false;
  profiles=next;return true;
}
static bool commitProfile(const Config &c){
  ProfileStore next=profiles;
  int i=profileIndex(c.ssid);
  if(i<0){if(next.count>=MAX_PROFILES){wipe(&next,sizeof next);return false;}i=next.count++;}
  next.magic=PROFILES_MAGIC;next.locked=c.locked;
  memcpy(next.salt,c.salt,sizeof next.salt);memcpy(next.verifier,c.verifier,sizeof next.verifier);
  memcpy(next.entries[i].ssid,c.ssid,sizeof c.ssid);memcpy(next.entries[i].wifi,c.wifi,sizeof c.wifi);
  bool ok=persistProfiles(next);wipe(&next,sizeof next);return ok;
}
static bool operatorHold(){return portal&&(natOn||WiFi.softAPgetStationNum()>0);}
static bool candidateDeparted(){
  if(operatorHold()){candidateEmpty=false;return false;}
  if(!candidateEmpty){candidateEmpty=true;candidateEmptyAt=millis();}
  return (uint32_t)(millis()-candidateEmptyAt)>=BOOT_LEAVE_GRACE;
}
static bool canManageProfiles(){return configured()&&!candidate&&!joining&&!hasIP()&&!scanning&&!autoScanning&&!wantJoin;}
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
static void stopTunnel(){wipe(nostrSecret,32);if(tunnel){
#if TTY_HTTP
if(ROUTES[routeIndex].kind==HTTP_ROUTE)pollStop();else
#endif
ws.disconnect();tunnel=false;}routeFailed=false;routeRetry=false;brokerStage=0;brokerUsed=0;relayUpgradeAt=0;relayReady=false;allowPeers=false;clearPeers();}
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
static void cancelScan(){
  if(scanning||autoScanning){esp_wifi_scan_stop();WiFi.scanDelete();}
  scanning=autoScanning=false;wantScan=false;
}
static void beginJoin(){
  cancelScan();
  stopTunnel();localOnly();WiFi.setAutoReconnect(false);WiFi.disconnect(false,false);
  WiFi.mode(portal?WIFI_AP_STA:WIFI_STA);
  const Config &c=candidate?pending:cfg;
  WiFi.setMinSecurity(c.wifi[0]?WIFI_AUTH_WPA_PSK:WIFI_AUTH_OPEN);
  WiFi.begin(c.ssid,c.wifi);joining=true;hadIP=false;seenReady=false;saveFailed=false;
  joinAt=millis();lastIPAt=joinAt;lastReadyAt=joinAt;probeCode=0;lastProbe=0;lastNtp=0;
  WiFi.setAutoReconnect(!autoManaged);note="Joining upstream Wi-Fi: "+String(c.ssid);
  Serial.printf("Joining Wi-Fi: %s (%s)\n",c.ssid,autoManaged?"saved":"manual");
}
// Nonblocking boot gate. Do not use browser unload events; an associated
// phone may have backgrounded or closed its captive mini-browser.
static void serviceBootSetup(){
  if(!bootWindow)return;
  // A submitted configuration owns the normal provisioning flow from here.
  if(wantJoin){bootWindow=false;wantResume=false;return;}
  const uint32_t now=millis();
  const bool occupied=portal&&WiFi.softAPgetStationNum()>0;
  if(occupied){
    if(!bootHeld){
      bootHeld=true;note="Setup held. Edit settings, use saved networks, or leave setup Wi-Fi.";
      Serial.println("Boot setup held by a connected station.");
    }
    bootEmpty=false;
  }else if(bootHeld&&!bootEmpty){bootEmpty=true;bootEmptyAt=now;}
  const bool expired=!bootHeld&&(uint32_t)(now-bootStarted)>=BOOT_WINDOW;
  const bool departed=bootHeld&&bootEmpty&&(uint32_t)(now-bootEmptyAt)>=BOOT_LEAVE_GRACE;
  if(!wantResume&&!expired&&!departed)return;
  resumeSaved();
}
// Scan-visible profiles first (highest RSSI first); hidden or unseen saved
// SSIDs are then probed directly, never arbitrary/open unsaved networks.
static void rankSaved(const int16_t *score,uint8_t count,uint8_t *order){
  for(unsigned i=0;i<count;i++)order[i]=i;
  for(unsigned i=1;i<count;i++){
    uint8_t item=order[i];unsigned j=i;
    while(j&&score[order[j-1]]<score[item]){order[j]=order[j-1];j--;}
    order[j]=item;
  }
}
static void waitSavedRetry(){
  stopTunnel();localOnly();WiFi.setAutoReconnect(false);WiFi.disconnect(false,false);
  joining=hadIP=false;autoWaiting=true;autoAt=millis();
  if(!portal)startPortal(false);
  note="No usable saved network yet. Retrying automatically when setup Wi-Fi is idle.";
}
static void tryNextSaved(){
  if(operatorHold()||autoCursor>=autoCount){waitSavedRetry();return;}
  selectProfile(autoOrder[autoCursor++]);beginJoin();
}
static void serviceSavedSearch(){
  if(!autoManaged||candidate||bootWindow)return;
  if(autoScanning){
    int n=WiFi.scanComplete();
    if(n==WIFI_SCAN_RUNNING&&(uint32_t)(millis()-autoAt)<AUTO_SCAN_TIMEOUT)return;
    if(n==WIFI_SCAN_RUNNING){esp_wifi_scan_stop();n=-1;}
    int16_t score[MAX_PROFILES];for(unsigned i=0;i<MAX_PROFILES;i++)score[i]=-32768;
    bool visible=false;
    for(int i=0;i<n;i++){
      const String ssid=WiFi.SSID(i);int p=profileIndex(ssid.c_str());if(p<0)continue;
      // Do not prefer an open lookalike for a password-protected profile.
      bool open=WiFi.encryptionType(i)==WIFI_AUTH_OPEN;
      if(open!=(profiles.entries[p].wifi[0]==0))continue;
      int16_t r=WiFi.RSSI(i);if(r>score[p])score[p]=r;visible=true;
    }
    autoCount=profiles.count;autoCursor=0;rankSaved(score,autoCount,autoOrder);
    WiFi.scanDelete();autoScanning=false;
    if(!visible&&!portal)startPortal(false);
    tryNextSaved();
  }else if(autoWaiting&&!operatorHold()&&!scanning&&(uint32_t)(millis()-autoAt)>=AUTO_RETRY){
    startSavedSearch();
  }
}
static void startSavedSearch(){
  cancelScan();stopTunnel();localOnly();WiFi.setAutoReconnect(false);WiFi.disconnect(false,false);
  joining=hadIP=false;seenReady=false;autoManaged=true;autoWaiting=false;autoCount=autoCursor=0;
  WiFi.mode(portal?WIFI_AP_STA:WIFI_STA);
  if(operatorHold()){waitSavedRetry();return;}
  WiFi.scanDelete();autoAt=millis();int n=WiFi.scanNetworks(true,true);
  autoScanning=n==WIFI_SCAN_RUNNING||n>=0;
  note="Scanning for saved Wi-Fi networks...";
  if(!autoScanning){
    // Driver refused the scan: still try saved credentials directly.
    autoCount=profiles.count;for(unsigned i=0;i<autoCount;i++)autoOrder[i]=i;
    tryNextSaved();
  }
}
static void resumeSaved(){
  bootWindow=false;wantResume=false;candidate=false;saveFailed=false;wipe(&pending,sizeof pending);
  cancelScan();Serial.println("Selecting a saved Wi-Fi network.");
  if(portal)closePortal();
  startSavedSearch();
}
static void startTunnel(){
  relayUpgradeAt=0;routeAt=millis();routeFailed=false;brokerStage=0;brokerUsed=0;
  const size_t bundleSize=(uintptr_t)ttyCABundleEnd-(uintptr_t)ttyCABundleStart;
  if(!bundleSize||esp_crt_bundle_set(ttyCABundleStart,bundleSize)!=ESP_OK){
    relayDiagnostic("SDK CA bundle unavailable or invalid; TLS not attempted");routeFailed=true;return;
  }
  const auto &r=ROUTES[routeIndex];
  relayDiagnostic("Trying provider "+String(r.host)+":"+String(r.port));
#if TTY_HTTP
  if(r.kind==HTTP_ROUTE){pollTLS.setCACertBundle(ttyCABundleStart,bundleSize);pollTLS.setHandshakeTimeout(3);tunnel=true;return;}
#endif
  static String target;target=r.path;
  if(r.kind==RELAY_ROUTE){if(target.endsWith("/"))target.remove(target.length()-1);target+=path;}
  ws.beginSslWithBundle(r.host,r.port,target.c_str(),ttyCABundleStart,bundleSize,r.kind==MQTT_ROUTE?"mqtt":r.kind==STOMP_ROUTE?"v12.stomp":"");
  ws.setExtraHeaders(r.kind==RELAY_ROUTE?headers.c_str():"");
  ws.onEvent(event);ws.setReconnectInterval(2000);ws.enableHeartbeat(20000,5000,2);tunnel=true;
}
static void serviceTransport(){
  const uint32_t now=millis();
  if(routeRetry&&(uint32_t)(now-routeRetryAt)<1500)return;
  routeRetry=false;
  if(!tunnel){
    unsigned tried=0;
    while(tried<ROUTE_COUNT&&routeBlockedUntil[routeIndex]&&(int32_t)(now-routeBlockedUntil[routeIndex])<0){routeIndex=(routeIndex+1)%ROUTE_COUNT;++tried;}
    if(tried==ROUTE_COUNT)return;
    routeBlockedUntil[routeIndex]=0;
    startTunnel();
  }
  if(tunnel){
#if TTY_HTTP
    if(ROUTES[routeIndex].kind==HTTP_ROUTE)pollService();else
#endif
    ws.poll();
  }
  if(relayReady&&(ROUTES[routeIndex].kind==MQTT_ROUTE||ROUTES[routeIndex].kind==NATS_ROUTE)&&(uint32_t)(millis()-brokerPingAt)>=10000){
    if(brokerPingPending)routeFailed=true;
    else{
      brokerPingAt=millis();brokerPingPending=true;
      if(ROUTES[routeIndex].kind==MQTT_ROUTE){if(!mqttSend(0xc0,nullptr,0))routeFailed=true;}
      else if(!natsLine("PING\r\n"))routeFailed=true;
    }
  }
  if(routeFailed||(!relayReady&&(uint32_t)(millis()-routeAt)>=12000)){
    stopTunnel();routeIndex=(routeIndex+1)%ROUTE_COUNT;routeRetry=true;routeRetryAt=millis();
    relayDiagnostic("Switching independent rendezvous provider");
  }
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
// BEGIN GENERATED PORTAL (python3 embed_portal.py)
static constexpr size_t PORTAL_SIZE=17195;
static const uint8_t PORTAL_ZLIB[] PROGMEM={
  0x78,0xda,0xad,0x3c,0xfd,0x73,0xda,0x48,0xb2,0xbf,0xfb,0xaf,0x18,0xe3,0xdb,0x08,
  0xbd,0x80,0xf8,0x30,0x76,0x1c,0x40,0xe4,0x76,0xbd,0xbb,0xb5,0xb9,0x4b,0x36,0xa9,
  0x38,0xb7,0x57,0xf7,0x52,0xa9,0x57,0x63,0x69,0x00,0xd9,0x42,0xd2,0x49,0x02,0x9b,
  0x03,0xfe,0xf7,0xeb,0xee,0x99,0x91,0x46,0x02,0x1c,0x6f,0xea,0x2d,0x31,0x96,0x66,
  0x7a,0x7a,0x7a,0xfa,0xbb,0x5b,0xf2,0x8e,0x4f,0xfd,0xd8,0xcb,0xd7,0x89,0x60,0xf3,
  0x7c,0x11,0x4e,0xc6,0xf8,0xcd,0x42,0x1e,0xcd,0xdc,0x86,0x88,0x1a,0x70,0x2f,0xb8,
  0x3f,0x19,0x2f,0x44,0xce,0x99,0x37,0xe7,0x69,0x26,0x72,0xb7,0xb1,0xcc,0xa7,0xed,
  0xab,0xc6,0xe4,0x44,0x0e,0x47,0x7c,0x21,0xdc,0xc6,0x2a,0x10,0x0f,0x49,0x9c,0xe6,
  0x0d,0xe6,0xc5,0x51,0x2e,0x22,0x00,0x7b,0x08,0xfc,0x7c,0xee,0xfa,0x62,0x15,0x78,
  0xa2,0x4d,0x37,0xad,0x20,0x0a,0xf2,0x80,0x87,0xed,0xcc,0xe3,0xa1,0x70,0x7b,0xad,
  0x05,0x0c,0x2c,0x96,0x8b,0xf2,0x9e,0x3f,0x56,0xee,0x97,0x99,0x48,0xe9,0x86,0xdf,
  0xc2,0x7d,0x14,0xb7,0xf4,0x36,0xed,0x69,0x90,0xbb,0x5e,0xbc,0x12,0x29,0xe0,0xcc,
  0x45,0xca,0xbd,0x3c,0x58,0xd1,0x2e,0x33,0xa0,0x30,0x15,0x59,0xf0,0x1f,0x91,0xb5,
  0x57,0x41,0xb6,0xe4,0x61,0x8d,0x52,0x2f,0x0e,0x63,0x44,0x3a,0x17,0x0b,0x61,0x50,
  0xeb,0xf3,0xf4,0xbe,0x31,0x31,0x01,0x73,0x84,0x68,0x13,0xb8,0x01,0x77,0xd6,0xa5,
  0xff,0x00,0x34,0x0f,0xf2,0x50,0x4c,0x3e,0x7f,0xfe,0x17,0xdb,0xb2,0x1b,0x91,0x2f,
  0x93,0x71,0x47,0x0e,0x9d,0x8c,0xb3,0x7c,0x8d,0xbf,0x87,0x69,0x1c,0xe7,0x1b,0x73,
  0xc3,0x21,0x6e,0x33,0x6a,0xb7,0x73,0xf1,0x98,0x0f,0xcf,0xa6,0x5d,0xfc,0xc0,0xed,
  0x62,0x99,0x0b,0x7f,0x78,0xf6,0xda,0xc3,0x0f,0xdc,0x0b,0x38,0xc6,0xf0,0xac,0xff,
  0x1a,0x3f,0x70,0x9b,0xe5,0x69,0x1c,0xcd,0x86,0x67,0x17,0x3d,0xfc,0xe0,0xc0,0x32,
  0x9d,0x72,0x0f,0x40,0xba,0x1e,0x7e,0x60,0x64,0x8e,0xbc,0x18,0x9e,0xf5,0x3c,0xfc,
  0xc0,0xfd,0x2c,0x15,0x22,0x1a,0x9e,0x5d,0x79,0xbe,0xcf,0x71,0x05,0x5f,0xdc,0xe2,
  0xbc,0x18,0xdc,0x7a,0xaf,0x06,0x70,0x9f,0xe2,0x7e,0xd3,0x29,0xbf,0xe5,0xb7,0x78,
  0x37,0xec,0x75,0x93,0xc7,0xd1,0x14,0x0e,0x39,0x1c,0x74,0xbb,0xac,0x77,0x99,0x3c,
  0x76,0x7a,0xce,0x80,0x65,0xeb,0x2c,0x17,0x8b,0xf6,0x32,0x68,0x65,0x3c,0xca,0xda,
  0x20,0x8e,0x60,0x3a,0xba,0xe5,0xde,0xfd,0x2c,0x8d,0x97,0x11,0xa0,0x00,0x56,0x8c,
  0xe8,0x80,0xc3,0x15,0x4f,0x9b,0xf2,0x60,0xf6,0xa8,0xfd,0x20,0x6e,0xef,0x83,0x9c,
  0xee,0xda,0x28,0x8b,0x36,0xf7,0xef,0x96,0x59,0x0e,0xdb,0x74,0x7f,0x18,0x1d,0x1c,
  0xdd,0x9d,0xfc,0xcf,0xe6,0x36,0x7e,0xc4,0xf1,0x00,0xce,0x7a,0x1b,0xa7,0x3e,0xc8,
  0x1e,0x46,0x76,0xa8,0x92,0xad,0xdb,0xd8,0x5f,0x6f,0x16,0x3c,0x9d,0x05,0xd1,0xb0,
  0x3b,0x02,0xbd,0x69,0xcf,0x45,0x30,0x9b,0x2b,0x8c,0x75,0x8a,0x90,0x19,0x99,0x97,
  0xc6,0x61,0xd8,0xbe,0x15,0x73,0xbe,0x0a,0x80,0xbe,0x28,0x8e,0xc4,0x28,0x8f,0x97,
  0xde,0xbc,0x8d,0xda,0x12,0x47,0xc3,0x84,0x47,0xed,0x47,0x86,0xdf,0xeb,0x9d,0xc4,
  0x5f,0x41,0xbb,0x9a,0xd7,0xf6,0xf1,0x61,0xc4,0x0f,0xb2,0x24,0xe4,0xeb,0xe1,0x34,
  0x14,0x8f,0xa3,0x84,0xfb,0x3e,0x12,0x0b,0x6a,0xdb,0xec,0xf5,0x93,0xc7,0x96,0x88,
  0x56,0xcd,0x8c,0x4f,0xe1,0x60,0xa9,0xe0,0xed,0x20,0x02,0x73,0x69,0xe7,0x71,0x62,
  0xdb,0xec,0x49,0x90,0x14,0x77,0xf8,0x16,0xd0,0x6d,0x9c,0xe7,0xf1,0xe2,0x5b,0x50,
  0xa1,0x98,0x02,0xa6,0xdd,0xc9,0x97,0x79,0xe0,0xfb,0x22,0xfa,0xba,0xd1,0x04,0xe3,
  0xf1,0x4f,0x83,0x05,0x1a,0x0f,0x8f,0xf2,0x9d,0x03,0xc7,0x16,0xa1,0xe6,0x28,0x5f,
  0xe6,0xf1,0x88,0x4c,0x74,0x08,0x47,0x6e,0x22,0x4f,0x5b,0xe7,0x03,0x50,0x09,0x9b,
  0x58,0x20,0x67,0xba,0xc5,0xe1,0x67,0x69,0xe0,0x8f,0x66,0x3c,0x19,0x5e,0x25,0x25,
  0x13,0x90,0xa4,0x91,0x14,0xdb,0xb0,0x97,0x3c,0xb2,0x2c,0x0e,0x03,0x9f,0x49,0xad,
  0x90,0x0a,0x6c,0xab,0xe9,0x76,0xca,0xfd,0x60,0x99,0x0d,0xfb,0xb4,0xa2,0x2a,0xba,
  0xdd,0x09,0x7a,0x1c,0x30,0x6b,0x27,0x8d,0x1f,0x36,0x15,0x6e,0xf3,0x30,0x98,0x45,
  0xed,0x00,0xf4,0x31,0x1b,0x7a,0x02,0xad,0xbe,0xa0,0xc1,0x20,0x72,0x27,0xd7,0x6f,
  0x50,0xb1,0x82,0xe9,0xba,0xad,0x0c,0x77,0x98,0x25,0x60,0x30,0xa0,0x0d,0xf9,0x03,
  0x18,0x46,0x41,0x74,0x97,0x9d,0x03,0xa9,0xf0,0xb3,0x9b,0xf7,0x36,0xa8,0xfe,0xa4,
  0x97,0xc3,0xde,0x85,0xb2,0x06,0x50,0x64,0x92,0xfe,0xe5,0x45,0x77,0x14,0x8a,0x3c,
  0x47,0x77,0x04,0x88,0x70,0xa9,0xd3,0xed,0x5f,0x88,0xc5,0xa8,0xd0,0xc9,0xe7,0xd0,
  0xfa,0x0a,0x37,0xea,0xb7,0xc0,0x9d,0x89,0xd0,0x09,0xc5,0x4c,0x44,0xbe,0xb9,0x6b,
  0xbf,0xbe,0x6b,0xcd,0xb8,0xc8,0x4d,0xd8,0xc5,0x96,0x44,0x77,0xb6,0x9a,0x6d,0xe4,
  0xd1,0xd1,0x68,0x47,0x5a,0x5b,0xf1,0x1a,0x29,0x91,0x6a,0x3f,0x0d,0xc2,0x50,0x5e,
  0xa1,0x24,0xee,0xc5,0xd0,0x5b,0xa6,0x29,0x90,0x75,0x8d,0xc8,0xd5,0x98,0x62,0x60,
  0xcf,0xb9,0xd0,0x03,0x61,0x10,0x09,0x0f,0xa8,0x26,0xe9,0x98,0x83,0x77,0x31,0x6c,
  0x4f,0xa3,0xbb,0x93,0xdb,0x25,0xa8,0x65,0x04,0x5e,0x38,0x59,0xe6,0xad,0x4c,0x84,
  0xc2,0xcb,0x5b,0xdc,0x91,0x16,0x46,0x67,0x1b,0x06,0xd1,0x1c,0xdc,0x46,0xae,0x4e,
  0xa2,0xef,0x2a,0x96,0xb8,0xe0,0x51,0x90,0x2c,0x43,0x8e,0x37,0xa5,0xf3,0xe0,0x49,
  0x7b,0x0e,0xa7,0x09,0xf1,0x44,0xd2,0x0f,0x0f,0xf3,0x14,0xdc,0x50,0xc2,0x91,0xf6,
  0xdd,0x93,0x3b,0xab,0xc3,0xa0,0x73,0x30,0x35,0xd8,0x30,0xe8,0xc1,0xe5,0x71,0x7d,
  0x45,0xff,0x5b,0xd7,0x56,0x39,0x93,0xda,0xa6,0xc6,0x2a,0xed,0x96,0xde,0xd8,0x36,
  0xb4,0xaa,0x14,0xa5,0x94,0x2c,0xec,0xa5,0xe9,0xad,0x30,0x47,0x4b,0xfa,0x02,0xf4,
  0x0b,0x64,0x92,0xc1,0x11,0x93,0x98,0x22,0xda,0x37,0xf5,0xa9,0xae,0xe0,0x55,0x35,
  0x93,0x4e,0x96,0x96,0xe9,0x19,0x1a,0xf1,0x85,0x17,0xa7,0xc4,0x67,0xd2,0x07,0x45,
  0xd4,0x10,0x36,0xc3,0x10,0xeb,0x6f,0x62,0xd4,0xee,0x7c,0x3d,0x74,0x06,0x97,0x9a,
  0x20,0x5f,0x4c,0xf9,0x32,0xd4,0xfc,0x86,0x65,0x79,0xb3,0x80,0xb7,0x87,0x32,0xf2,
  0x16,0xa7,0x52,0xf7,0x1b,0xd3,0xac,0x65,0x1c,0x53,0xeb,0x9d,0x24,0x0d,0x40,0x81,
  0xd7,0x9b,0x3d,0x36,0x52,0x08,0x2b,0xb8,0x6e,0xea,0xbd,0x72,0x1f,0x3b,0x12,0xf5,
  0x70,0x1a,0x7b,0xcb,0x4c,0x09,0x5c,0xde,0x6c,0xe2,0x65,0x8e,0x7a,0x29,0x55,0xbc,
  0x82,0xe0,0x8c,0x7b,0xf8,0xd1,0xc4,0x13,0x38,0xe6,0x05,0x01,0x50,0xdf,0xe2,0xb5,
  0xfb,0x6c,0xb9,0x40,0xd2,0xaa,0xa3,0x05,0xf2,0x7e,0xa1,0x24,0x67,0x9e,0xe7,0x8d,
  0xd4,0x70,0x3b,0x9e,0x4e,0xc1,0xf1,0xe2,0xac,0xa2,0x6f,0x08,0x62,0xf3,0xc4,0x3c,
  0x0e,0xd1,0x0d,0xed,0x9b,0xef,0x4e,0x52,0xbe,0xe1,0x49,0x22,0x38,0xa8,0xb3,0xa7,
  0xc8,0xd6,0x6a,0x5f,0x1f,0x57,0x4a,0x25,0x83,0xc4,0xf0,0xbc,0xaf,0x65,0x8b,0xdc,
  0x9a,0x86,0xf1,0xc3,0x50,0x84,0x61,0x90,0x64,0x41,0x66,0x28,0x66,0x1b,0x58,0x0c,
  0x19,0xc4,0x32,0x0d,0x9b,0x90,0xd8,0xe4,0x7c,0x48,0xf7,0x1d,0xf0,0x15,0x2f,0x1f,
  0x21,0x98,0xfe,0x70,0x7e,0x0d,0x97,0x0c,0x2e,0xa3,0xcc,0xb5,0xe6,0x79,0x9e,0x0c,
  0x3b,0x9d,0x87,0x87,0x07,0xe7,0xe1,0xdc,0x89,0xd3,0x59,0xa7,0x0f,0x8e,0x18,0x81,
  0x2d,0x86,0xf9,0xd6,0x4f,0xf1,0xa3,0x6b,0x75,0x19,0x66,0x05,0xf0,0xcf,0x62,0xe8,
  0x4c,0x5c,0x0b,0x69,0xb3,0x98,0x74,0x0a,0xae,0xf5,0x43,0xff,0x5c,0x26,0x2f,0x7a,
  0x48,0x5a,0x9c,0x6b,0x81,0x3b,0xb1,0x7e,0x38,0xff,0x05,0x76,0x4c,0x78,0x3e,0x67,
  0xbe,0x6b,0x2d,0x06,0xec,0x92,0x0d,0xf0,0xd3,0x1e,0x58,0x1d,0x39,0x87,0x9b,0xc1,
  0x55,0xc3,0x34,0xae,0xd2,0x72,0xcc,0xc1,0x54,0x00,0x77,0x72,0xe0,0x8c,0xba,0x32,
  0xe7,0x92,0x38,0x0b,0x48,0x07,0x89,0x55,0x0c,0x53,0x1a,0x26,0x75,0x7f,0x77,0xe2,
  0x04,0x5e,0xe1,0x15,0x06,0x86,0xa3,0x1c,0x54,0x1d,0x65,0x61,0xc1,0x3b,0xe7,0x5e,
  0xac,0x21,0xfb,0x78,0x76,0x08,0xd2,0x2b,0xe1,0x1a,0x58,0x85,0xdf,0x94,0x52,0xfd,
  0xbf,0x3a,0x98,0xdd,0x19,0x10,0x55,0x50,0x74,0x1b,0xc6,0xde,0xbd,0xa4,0xbd,0x57,
  0x71,0x72,0x5a,0x33,0xda,0x0f,0x29,0x10,0xc7,0xa3,0xf5,0x03,0xb8,0x5c,0x61,0x64,
  0x77,0x7d,0x99,0xdd,0x5d,0xb0,0x65,0xd0,0x5e,0xc4,0x51,0x4c,0xb1,0xb1,0x75,0xf3,
  0xeb,0x7b,0xb8,0x6e,0x7f,0x12,0x33,0xf0,0xc4,0x69,0xeb,0x3a,0x8e,0x80,0x62,0x9e,
  0xb5,0x0a,0x88,0x91,0x4c,0xc7,0xa5,0xe1,0xf1,0x30,0x2c,0x54,0xb6,0x36,0xae,0x79,
  0xc7,0xa4,0xd1,0x6d,0x14,0x0f,0xba,0xe6,0xc1,0x88,0xdb,0x4a,0x1c,0x7d,0x43,0x1c,
  0x7d,0x15,0xcd,0x8d,0xfb,0x9d,0x93,0xe5,0xb0,0xb0,0x35,0x8d,0xd3,0xc5,0xe6,0x60,
  0x0a,0x52,0xf1,0xf0,0x2a,0x38,0xee,0x9c,0x39,0xf8,0x51,0x33,0xba,0x42,0xb4,0xfc,
  0x56,0x34,0x3d,0xc2,0x3a,0xc8,0x96,0x40,0xe7,0x9f,0xa5,0x0a,0x17,0x87,0x37,0xa9,
  0x05,0xf9,0x87,0x39,0x2c,0xa4,0x4c,0x02,0x8d,0x1c,0xf7,0xda,0x39,0x3e,0x94,0x0a,
  0xf2,0x10,0x57,0x25,0x3f,0xae,0x0a,0x15,0xd2,0x5a,0x72,0x51,0x4b,0x77,0x5f,0x5d,
  0xe2,0x47,0x52,0xf8,0x05,0x6d,0x1d,0xbc,0x25,0xcf,0x05,0x14,0x47,0x11,0x44,0xef,
  0x1c,0x54,0xf2,0x6b,0xc5,0x09,0x51,0x21,0x60,0x3f,0x09,0xcf,0x88,0x96,0x3d,0x2d,
  0x3c,0xb6,0x32,0x8e,0xd0,0x0f,0x56,0x77,0xa1,0xf2,0xe3,0x38,0xec,0x91,0x1d,0x8e,
  0xad,0x12,0x69,0x1a,0xa7,0xd5,0x0d,0x52,0xf4,0xa4,0x47,0x00,0x8f,0x60,0xa7,0x25,
  0x27,0x4e,0x26,0x12,0x43,0x23,0x25,0x6f,0x21,0x47,0x3f,0x62,0xa2,0x4a,0x3b,0x30,
  0x4b,0xec,0xee,0x7c,0x28,0x0e,0x83,0x30,0xdb,0x7c,0x8f,0x51,0x1b,0xb9,0x41,0xb7,
  0x9a,0x1b,0x1c,0xd6,0xcb,0x9d,0x0a,0x46,0x9b,0x5a,0x5a,0x60,0x1a,0x07,0x22,0xfa,
  0xb3,0x69,0x42,0x35,0x0f,0xd6,0x16,0x14,0x06,0x19,0x90,0x83,0x55,0xeb,0x81,0x3a,
  0xc9,0xcc,0xce,0x34,0x59,0xc3,0xa1,0x36,0x7e,0xc5,0x94,0x36,0x8c,0xde,0x43,0xc0,
  0x33,0xeb,0x0d,0x0d,0xcc,0x8c,0x24,0xf5,0xdc,0x48,0x52,0x31,0x7f,0x55,0xcb,0xbf,
  0xc4,0x09,0x54,0x2b,0xcc,0x5c,0x40,0xb9,0x1e,0x1a,0x3d,0xa4,0x9a,0x28,0xdd,0x66,
  0xef,0xaa,0xeb,0x0b,0x48,0x03,0xfc,0xb0,0xe6,0x06,0xe0,0x0b,0x4a,0xcd,0x05,0x8c,
  0xe4,0x54,0xb0,0x2f,0x17,0x51,0x46,0x35,0x0d,0x03,0x6e,0x61,0xb9,0xd4,0x6d,0xf5,
  0xa6,0x20,0x03,0x3c,0xed,0x40,0x7b,0xe6,0xc2,0xee,0xf7,0x25,0x82,0x4e,0xc7,0xcf,
  0x5b,0xbe,0x5f,0x54,0x9c,0x3b,0xb8,0x36,0x32,0x2a,0x0a,0x30,0x07,0xea,0xde,0x23,
  0xee,0xe3,0x8c,0xf4,0x72,0x5f,0x7f,0xcf,0x20,0x97,0x12,0x87,0x52,0x84,0x33,0x9e,
  0x41,0x40,0xcf,0x0f,0x7a,0x3b,0x72,0x87,0x39,0xe4,0x27,0xb4,0xb8,0x52,0xc8,0x1c,
  0x75,0x5f,0xc6,0x8a,0x21,0xf0,0x29,0x5f,0x57,0xc5,0xe4,0x64,0x0b,0x70,0xdb,0x75,
  0x5f,0x59,0xd3,0xb4,0x9d,0x93,0x0a,0x70,0xf4,0x9b,0x67,0xd6,0x39,0xdf,0xf0,0x82,
  0xe7,0xa6,0x04,0x6a,0xbb,0xf5,0xaf,0x8a,0xdd,0x18,0xa5,0x54,0x5a,0x77,0x0c,0xc7,
  0xd8,0xbb,0xaa,0xae,0xe9,0x8e,0xb8,0x87,0x04,0x14,0x69,0x1f,0xe7,0x87,0xc3,0x7a,
  0x96,0x04,0xe0,0xe8,0xd2,0x23,0xea,0x58,0xc4,0x6b,0xe7,0xa2,0xcc,0xf6,0x54,0xdb,
  0xa5,0xf4,0x15,0x7a,0x13,0xd5,0xbf,0xd9,0x77,0xd0,0x60,0x30,0x0b,0x99,0x64,0xe3,
  0x76,0xcc,0xb9,0xbc,0xc8,0x18,0x3a,0x3e,0x9e,0xc2,0x81,0xa6,0xd8,0x05,0x13,0xbb,
  0xbf,0x42,0x90,0x9c,0xa6,0x7c,0x21,0x32,0x86,0x40,0x9b,0x3c,0xde,0xd7,0xf8,0xf3,
  0x4b,0xa9,0xf1,0xbb,0xbf,0x2e,0x84,0x1f,0xf0,0x66,0x92,0x8a,0xa9,0x48,0x33,0xd4,
  0x9e,0xa5,0x27,0x7c,0x08,0xde,0x32,0xdf,0xa1,0x5b,0x7b,0x53,0x1c,0xae,0xdc,0x9f,
  0xe4,0xbb,0x3b,0x19,0x77,0x64,0x4b,0x6a,0xdc,0x91,0x0d,0x3d,0x6c,0x77,0x60,0x5b,
  0x8c,0x03,0x75,0x1e,0x04,0xf9,0xcc,0x6d,0x50,0x43,0xa0,0xc1,0x78,0x1a,0xf0,0x36,
  0x15,0xa8,0x90,0xde,0xdf,0xae,0xdd,0x06,0xf5,0xb4,0xb0,0x87,0x26,0x0b,0xeb,0xc9,
  0x78,0xde,0x63,0x81,0x5f,0x8c,0x8f,0x31,0x93,0xd4,0x69,0x62,0xa3,0x48,0x13,0x15,
  0x22,0xd9,0x85,0x00,0xe0,0x74,0x89,0xb0,0x29,0x44,0x18,0x06,0x60,0xc0,0xde,0x06,
  0x03,0xdc,0xfd,0x06,0x93,0x79,0x62,0xa3,0x77,0xde,0x60,0x52,0x0e,0x70,0x0d,0xc3,
  0xe9,0x23,0xce,0x76,0x26,0x63,0x95,0x36,0x36,0x20,0x6d,0xbc,0x60,0xe7,0xec,0xbc,
  0x0d,0x3f,0x8b,0x0b,0xd6,0x9d,0x9f,0xe3,0x2c,0x26,0x8e,0xd4,0x82,0x1b,0x83,0x5f,
  0x8b,0x18,0x1d,0xd2,0x6d,0x98,0x95,0xd5,0xe0,0x60,0x0d,0xdd,0x98,0x74,0x58,0x26,
  0x7b,0x76,0xb8,0x10,0xf9,0xd2,0x9b,0x48,0x1c,0x78,0x36,0x8c,0x2b,0x8d,0x82,0x31,
  0x74,0x63,0x44,0x99,0x46,0x19,0x2b,0xe1,0x4c,0x81,0x86,0x83,0xa0,0x03,0xb7,0x9d,
  0xc0,0xc0,0x43,0xf0,0x70,0x98,0x18,0xa9,0x92,0x46,0xd8,0x98,0xbc,0x8b,0x39,0x2a,
  0x63,0xb1,0xb3,0x26,0x40,0xb2,0x17,0xf8,0xdc,0x9f,0xfc,0x1e,0xfb,0x82,0x81,0xce,
  0xa6,0x22,0xcb,0x60,0xa6,0x3f,0x19,0xfb,0xc1,0x4a,0xef,0x23,0x93,0x2b,0xd8,0xca,
  0x43,0x28,0xdc,0x06,0x46,0x0a,0xb4,0x8e,0xe3,0x8c,0x3b,0x38,0x03,0x42,0xa6,0xf4,
  0x8b,0x20,0xbc,0x38,0x59,0x17,0x07,0xc2,0x54,0xb8,0xc1,0xb0,0xe9,0xeb,0x36,0x24,
  0x8c,0x29,0x76,0xb7,0x71,0x0d,0xc0,0x2c,0x42,0xe4,0x88,0x98,0x91,0xa0,0xeb,0xa3,
  0xdf,0x27,0x77,0x29,0xf5,0x8b,0x42,0xea,0xaf,0x4b,0xa1,0xbf,0x96,0x32,0x47,0xcd,
  0x30,0xa4,0xfe,0xbe,0xd7,0x63,0x17,0x7f,0x9c,0x3b,0x17,0x3f,0xc2,0x04,0xc3,0x9f,
  0x2e,0x7d,0x5e,0xc3,0x55,0x7f,0xde,0xbe,0xac,0x0d,0xf7,0x19,0x80,0xae,0xea,0xa3,
  0xe7,0x78,0xd7,0xfb,0xed,0xa2,0x50,0x98,0x71,0x47,0x1e,0x1b,0x2e,0x80,0xaf,0xc0,
  0xf2,0x44,0xb3,0x06,0x73,0xc6,0x86,0xe6,0xe9,0x6f,0x78,0x33,0xf9,0xbb,0x10,0x09,
  0xcb,0xe7,0x41,0x86,0xe7,0x66,0x50,0xbd,0xae,0x40,0xa6,0xc0,0xe3,0x04,0x45,0x95,
  0xea,0x85,0x90,0x55,0xa0,0x8d,0xa0,0x98,0x48,0xf0,0x22,0x47,0xf5,0xc8,0x0a,0x9e,
  0x53,0x0a,0xdb,0x50,0xd2,0x85,0xe0,0x1b,0xa7,0xf7,0x24,0x58,0x63,0x09,0x5f,0x09,
  0xff,0x53,0xfc,0x50,0x2c,0x49,0xf1,0x5a,0x32,0x12,0xb8,0x4d,0xd9,0x75,0x09,0x58,
  0x95,0xd8,0x0d,0x0e,0xb1,0x7f,0x06,0xed,0x5f,0x03,0x16,0x49,0xec,0xa0,0x68,0xe3,
  0x38,0x41,0x1f,0x00,0xd9,0x49,0xb8,0x04,0x01,0x36,0x26,0x12,0x4c,0x03,0x8c,0x3b,
  0x72,0x1e,0x99,0x42,0xd8,0x2b,0x1a,0x03,0x6e,0x68,0x26,0xf2,0x67,0xeb,0xcc,0xaf,
  0x04,0xce,0x24,0x22,0xd8,0x24,0x33,0xb7,0x2a,0x74,0xa8,0x0e,0x55,0xcc,0xeb,0x7e,
  0xc2,0x9f,0x53,0xab,0x42,0x4b,0xce,0xd9,0x60,0xde,0xeb,0xbe,0x87,0xba,0xf2,0x8f,
  0xfe,0x7c,0xb0,0xea,0xbf,0xbf,0x60,0x83,0x10,0xa5,0xde,0x9d,0x5f,0xbc,0x03,0x15,
  0x1a,0xbc,0x7f,0xc5,0x5e,0xad,0x06,0x8b,0x7e,0x7b,0xb0,0x1a,0x1c,0x57,0x03,0x74,
  0xbd,0xd2,0x5c,0xa6,0x33,0xd8,0x11,0x12,0x08,0x2f,0x86,0xac,0x42,0xa0,0xcd,0x43,
  0x99,0xaf,0x05,0x6c,0xc8,0x07,0xcc,0x1f,0x03,0x94,0x94,0x4b,0x16,0x80,0x58,0xe4,
  0xb3,0x03,0x79,0x6d,0x34,0x02,0xdc,0x46,0x45,0x3a,0x55,0xe6,0xd5,0xa6,0x20,0x63,
  0x09,0x45,0x34,0x43,0x03,0x39,0x47,0x57,0x28,0xfe,0xbd,0x0c,0xc0,0xc5,0x4b,0x82,
  0x78,0x12,0xe4,0x10,0x75,0xff,0xa3,0x48,0x82,0xd8,0x01,0x9e,0xda,0x9b,0x0b,0xef,
  0x1e,0x64,0xc6,0xc3,0x0c,0xf9,0x62,0x88,0x31,0xf3,0x78,0xf4,0xa4,0x10,0x95,0x64,
  0x6e,0x00,0x4e,0x2a,0x50,0x4d,0xb3,0xca,0xf1,0xef,0x94,0x4d,0x9f,0x5d,0xf2,0xd7,
  0xec,0x35,0x59,0x62,0x0f,0x6a,0x4f,0xd6,0x7d,0x3f,0x60,0x57,0xce,0x05,0xbf,0x64,
  0x97,0x6a,0xf0,0x8a,0xa1,0xec,0x7a,0x3d,0x0e,0xbe,0x5d,0x0d,0x0d,0x58,0x17,0xe5,
  0xe4,0x05,0xa9,0x17,0x0a,0xe6,0xc1,0x7e,0x57,0x70,0x8c,0x35,0x06,0x0a,0x8c,0x1d,
  0xc0,0x4f,0x08,0xaa,0x0d,0xd9,0x8b,0x68,0x98,0xdd,0xcc,0x86,0xee,0x49,0x34,0x30,
  0xf4,0x1d,0x97,0xb5,0x61,0x50,0x85,0xc5,0x54,0x4e,0xfe,0x73,0x90,0xd1,0x03,0xa6,
  0x7d,0xc3,0x2a,0x8c,0xb2,0x6e,0x5f,0xd7,0xf3,0x38,0x86,0x9c,0x25,0xd2,0xf6,0x5d,
  0xb7,0xaf,0x27,0xd5,0xe7,0x21,0x98,0x06,0x5a,0x7d,0xe4,0xb5,0x14,0x54,0x02,0xd0,
  0x80,0xee,0xb0,0x3a,0xe9,0x49,0xd6,0x0c,0xa6,0xb0,0xaf,0xf0,0x31,0xb6,0x1d,0xd0,
  0xad,0x12,0x89,0xa1,0x5c,0x97,0x83,0xba,0x92,0x47,0xe2,0xa1,0x5d,0x80,0x56,0xf5,
  0x68,0x6e,0x78,0xa6,0x6f,0x39,0x83,0x1b,0x00,0x66,0xf5,0x8d,0x09,0x20,0xc1,0x88,
  0x26,0xfc,0x52,0x55,0xbf,0x4b,0xa5,0xd0,0xb5,0x5f,0xdd,0x60,0x0f,0xe9,0x8a,0x0d,
  0xb2,0x4b,0xb8,0x1b,0x30,0xfa,0xbe,0x01,0xf5,0x82,0x7f,0x57,0xf8,0x45,0x40,0xf2,
  0xfb,0x7f,0x0f,0xab,0xd2,0x15,0xe9,0x51,0xcf,0x79,0x75,0x5c,0x4b,0xe8,0x40,0x85,
  0xc4,0x30,0x23,0x95,0xd1,0x81,0x2e,0x3f,0x99,0x0e,0x5a,0x0a,0x52,0xf2,0x84,0xcc,
  0x11,0x63,0x74,0x09,0xab,0x25,0xab,0x6e,0x94,0xca,0xf4,0x1a,0x93,0x7f,0x80,0xc2,
  0x64,0x86,0xfb,0xd6,0x0c,0x1b,0x77,0x68,0x6f,0x19,0x31,0xae,0xe7,0x3c,0x67,0x98,
  0xe0,0xea,0x74,0xc0,0xd0,0xde,0x05,0x84,0x64,0x8d,0x5d,0x5e,0x57,0x62,0x79,0xb9,
  0x72,0x2f,0x20,0x60,0xff,0x08,0x22,0xc9,0xe4,0xa3,0x56,0xa2,0x04,0xd2,0x4e,0x72,
  0xcc,0xa5,0xea,0x56,0x57,0x60,0x91,0xd6,0x98,0xfc,0x18,0xad,0xc1,0xb4,0x20,0x86,
  0x83,0x38,0x74,0x42,0x70,0x6c,0xc5,0x3d,0x44,0x4f,0xc3,0xbd,0x53,0x30,0x15,0x8f,
  0x50,0xdb,0x40,0x74,0x2c,0x4e,0xb4,0x6f,0x27,0xa5,0x59,0xa4,0x71,0xbc,0x28,0x98,
  0x47,0xd7,0x4f,0x9a,0xc5,0x27,0x00,0x31,0xac,0xe2,0xaa,0x7d,0x39,0x60,0x3f,0xde,
  0x5c,0xbf,0x7d,0x5b,0x33,0x8b,0x0a,0x5c,0x03,0xeb,0x44,0x6d,0x15,0x57,0x7f,0xc6,
  0x46,0x0a,0xe7,0x0c,0x34,0x57,0xd2,0x2d,0x4a,0x10,0xcb,0x14,0x52,0xf6,0xbc,0x35,
  0xed,0xd9,0xf2,0x76,0x11,0xe4,0x66,0xd4,0x0b,0xa4,0x91,0x41,0xfa,0x5e,0x66,0x0c,
  0x32,0x97,0x2f,0x35,0xac,0x92,0x59,0xaa,0x1d,0xde,0xe1,0x69,0xc0,0xf1,0xc8,0xbb,
  0x22,0x97,0x54,0x5a,0x0c,0x69,0x3f,0x86,0xb4,0x2a,0x6d,0xa9,0x58,0x08,0xec,0xe4,
  0x94,0x1b,0x61,0xf1,0x57,0x37,0x67,0xb5,0x29,0x66,0x0c,0x4a,0x31,0x01,0x13,0xc3,
  0x02,0x3b,0xdd,0x33,0x92,0x0a,0x72,0xa8,0xe0,0xc5,0xb3,0x50,0x97,0x8a,0x5f,0x26,
  0x24,0x05,0xdd,0x06,0x4a,0x28,0x7c,0xf2,0x67,0x21,0x04,0x55,0x8f,0x66,0x86,0xf7,
  0x2d,0x90,0x25,0x12,0x0f,0xd6,0xe0,0x8d,0x6a,0xa2,0x27,0x13,0x73,0x1e,0x0a,0x7c,
  0x71,0xa1,0xe0,0x73,0x52,0xac,0xc1,0x82,0xb9,0xb2,0x84,0x19,0x95,0xb4,0x56,0xa8,
  0x60,0x85,0xea,0x08,0xa5,0x22,0x0c,0x69,0x49,0xa0,0x76,0xe7,0xb1,0x2c,0x31,0x28,
  0x23,0x4f,0xaa,0x87,0xc2,0x1a,0x30,0x9b,0x1f,0xd3,0x8f,0xda,0xc1,0xbe,0xcb,0x49,
  0x2e,0xce,0xc1,0xfb,0x61,0xe6,0x8b,0x3f,0xe0,0x1c,0xdb,0xa5,0x97,0xfb,0x95,0x36,
  0x37,0x18,0x94,0x09,0x6a,0xf4,0x10,0x65,0xb2,0xf3,0x50,0xee,0x5d,0x4b,0x71,0x8d,
  0xfc,0x95,0x65,0x54,0xfb,0x47,0xd2,0x23,0x19,0x87,0x8b,0xf8,0xd3,0x02,0x9b,0xfc,
  0x12,0xa1,0xda,0xb3,0x64,0x8e,0x6e,0x24,0x8d,0x97,0x39,0x95,0x43,0x5a,0xab,0x74,
  0x42,0x1c,0xc6,0x33,0xd3,0x1c,0x28,0x81,0x2e,0xc8,0xaa,0x66,0xec,0x93,0x4f,0xf4,
  0x4c,0x52,0xa6,0xe9,0xa4,0xae,0x2d,0x86,0xbe,0x8a,0x11,0x0e,0xc6,0x23,0x9f,0x7c,
  0x4d,0x02,0x0e,0x7a,0x5e,0x68,0x08,0x03,0x5d,0x5e,0x64,0x0e,0x43,0x45,0xbc,0xe1,
  0x53,0x60,0x66,0xe7,0x7a,0x9e,0xc6,0x0b,0x31,0x62,0xd8,0x4c,0x8a,0x53,0x18,0x09,
  0xd7,0xda,0x48,0x99,0x07,0x79,0x16,0x36,0xc6,0x19,0xd8,0xc1,0x1f,0x1f,0x7f,0x67,
  0x45,0xc0,0x25,0xe9,0x8e,0xb9,0x26,0x48,0x36,0xcd,0x98,0x3a,0xf8,0x1c,0x2a,0x76,
  0x20,0x52,0x3e,0x62,0x89,0x04,0xbe,0x97,0x90,0x85,0x0e,0x78,0x93,0x0e,0x30,0x85,
  0x63,0x36,0xec,0x36,0xfe,0xef,0x36,0xe4,0xd1,0x3d,0xfa,0x92,0x10,0x55,0x0e,0x09,
  0x17,0x29,0x78,0x56,0x2a,0xf6,0x53,0xb0,0xd4,0xc9,0x07,0x3c,0x8b,0x26,0x9b,0xce,
  0x34,0xee,0xf0,0x6a,0x7c,0xce,0xe3,0xe4,0x69,0xa6,0xdf,0x00,0xc4,0x3e,0xb3,0xc9,
  0x84,0x4d,0x44,0x2b,0x7c,0xc5,0x63,0xfd,0x34,0xaa,0x4f,0x22,0x4f,0xd7,0x48,0x2e,
  0x5f,0x97,0x98,0xea,0x12,0x91,0x3b,0x81,0xcb,0xc8,0xf2,0x0c,0x12,0x71,0x74,0xb1,
  0x92,0xd7,0x71,0x04,0x5c,0x95,0xc1,0x43,0x9d,0x28,0x01,0x41,0x04,0xa0,0x77,0x71,
  0x24,0x79,0xd9,0x51,0x0a,0x89,0x09,0x93,0x6c,0x0f,0x12,0x69,0x7e,0xc0,0x67,0x51,
  0x0c,0xa1,0xc3,0xc3,0x58,0xa6,0x5a,0x85,0x85,0xc5,0x01,0xfd,0x1a,0xf8,0xfb,0x0c,
  0xc6,0x78,0x2e,0x65,0x24,0x04,0x7a,0x9b,0xb1,0x1f,0x16,0x25,0x3d,0x56,0xf1,0xc0,
  0xb9,0x10,0xbf,0xe4,0x96,0x87,0x6b,0xc8,0x69,0x8c,0x2d,0x01,0x12,0x1e,0x79,0x02,
  0xa9,0x9a,0x0e,0x03,0x92,0xa7,0xc1,0x6c,0x99,0x2a,0x5e,0xa0,0x86,0x32,0xa0,0x26,
  0xc3,0x92,0x08,0x82,0x32,0x75,0x6e,0x94,0xcf,0xe8,0x60,0x8b,0x06,0x4d,0xd4,0x4b,
  0x83,0x04,0x22,0x23,0xf8,0xfd,0x2c,0x67,0x7f,0x71,0x01,0xfd,0xc4,0x8f,0x3d,0x70,
  0xb6,0x51,0xee,0x80,0x16,0xfd,0x12,0x0a,0xbc,0xfc,0x69,0xfd,0xd6,0x6f,0x06,0xbe,
  0xdd,0x62,0x50,0xc2,0xb8,0x7f,0x69,0x5a,0xf0,0xcb,0xb2,0x47,0x27,0x10,0xba,0x98,
  0x97,0xa5,0x53,0xd7,0xb2,0xf4,0x4b,0x58,0x2e,0xa5,0x60,0xad,0xdb,0x65,0xb6,0x56,
  0x97,0xe0,0xc3,0x42,0x10,0x99,0xba,0x93,0xad,0x7a,0x75,0x23,0xfd,0x15,0x24,0x6e,
  0xf2,0x16,0x7d,0x72,0x09,0x89,0x22,0x76,0xa3,0x65,0x18,0x8e,0x4e,0xa6,0xcb,0x48,
  0x8a,0x02,0x33,0x91,0xa6,0xbd,0x91,0xe4,0xca,0x44,0x03,0xc9,0xc1,0x61,0xcb,0x76,
  0x64,0x72,0xe0,0xba,0x96,0x9c,0xb1,0x46,0x30,0x85,0xc1,0x1d,0xa6,0x94,0x74,0x4e,
  0xe5,0x8c,0x31,0xa1,0x23,0xad,0xbb,0x37,0xa3,0xc3,0xa8,0x5e,0xb4,0x2b,0xc9,0xc8,
  0xd6,0x91,0xf7,0x09,0x53,0xae,0x82,0x96,0x0c,0x33,0x89,0xd3,0xd3,0x26,0x12,0xfd,
  0xe2,0x05,0xfd,0x72,0x20,0xef,0x81,0x42,0x42,0x64,0xdb,0xed,0x97,0xaf,0xb6,0x13,
  0x44,0x5e,0xb8,0xf4,0x45,0xd6,0x84,0x1d,0xb0,0x8e,0xd3,0xf4,0xda,0x36,0xed,0xa9,
  0x32,0x3f,0x83,0x54,0x44,0x59,0x4c,0x55,0xe8,0xa1,0x99,0x60,0xda,0xa4,0x0b,0xdb,
  0x00,0xa1,0x0c,0x51,0xb3,0x73,0x24,0x29,0xa3,0x39,0x17,0x21,0x5f,0xbc,0xd8,0x07,
  0xc5,0x0d,0xb0,0x2c,0x30,0xf1,0x13,0x08,0x4e,0x60,0x76,0x7e,0x70,0x42,0xad,0x30,
  0x53,0x24,0x9a,0x7b,0x63,0xdd,0x1c,0xc8,0x39,0xad,0xa1,0x75,0xbc,0xac,0xb0,0x6a,
  0x6c,0x2d,0x38,0x7a,0xe7,0x22,0x13,0x47,0x06,0xab,0x47,0x9a,0xd5,0xb0,0x85,0x7b,
  0xf7,0xe2,0xc5,0x5d,0x85,0xc3,0x44,0xb0,0x6a,0x76,0x54,0xb8,0x08,0x43,0x8e,0xcc,
  0xbb,0x10,0x44,0x36,0x20,0xcc,0x53,0xa1,0xaa,0x6e,0xb7,0xa7,0x77,0xf8,0xe3,0x40,
  0x5d,0xfa,0x9e,0x47,0x7c,0x26,0xb6,0x5b,0x73,0xe5,0xb8,0x0f,0xb3,0x7a,0x03,0x2d,
  0x39,0x29,0x1c,0x99,0xf6,0x18,0x3b,0x36,0x89,0xb4,0x02,0x91,0x5d,0x03,0xab,0xef,
  0x8b,0xf6,0xa3,0x90,0x1b,0x5a,0x21,0x17,0x61,0xd6,0x53,0x62,0xd6,0xd6,0x02,0xd0,
  0x6a,0x0f,0x6d,0xf0,0xfe,0x8b,0x17,0x40,0xbb,0x9c,0xb7,0x2b,0x4b,0x0f,0xed,0x56,
  0x28,0x06,0xf7,0xd7,0xa8,0xb3,0x84,0xcb,0x58,0xac,0x92,0xc0,0x63,0xab,0x91,0x52,
  0x48,0x22,0x8d,0x13,0xe3,0xac,0xb1,0x90,0xb2,0x47,0x98,0xc6,0x87,0x17,0xd7,0xea,
  0x05,0x47,0x04,0x79,0x63,0xfd,0x13,0xdc,0xb2,0x6c,0x26,0x5a,0x43,0xe3,0x04,0x68,
  0xb2,0xe0,0xcd,0xb0,0xcf,0xc8,0xb2,0x25,0x65,0xef,0xd3,0x65,0x28,0x23,0x81,0xf5,
  0xc6,0xfa,0x24,0x34,0x45,0x43,0x4b,0xb9,0x65,0x32,0x6d,0x6c,0x42,0x3c,0x25,0x48,
  0x6c,0x32,0x20,0x1c,0x24,0x0e,0x87,0xc1,0xee,0x1c,0x15,0xb8,0x08,0x1b,0x04,0x32,
  0x13,0x0c,0x86,0x64,0xd0,0xaa,0xaf,0x25,0x2d,0x22,0x6e,0x1d,0xc0,0x4a,0x4c,0xad,
  0x40,0x68,0x26,0xd1,0xcc,0x76,0xab,0x85,0x48,0x5b,0xaa,0x76,0xde,0x21,0x11,0x37,
  0x09,0x1e,0xe4,0xaa,0x9c,0x22,0x49,0x06,0xaf,0x0f,0xea,0x83,0x42,0xae,0x60,0x4d,
  0x93,0x02,0x13,0xbe,0xa1,0xa6,0x3f,0x35,0x8d,0x5b,0xf4,0x40,0x69,0x03,0xa8,0xb0,
  0xfd,0x8c,0xf4,0xf3,0x9c,0x03,0x19,0x8e,0x6c,0x41,0xd3,0xb7,0x64,0x06,0x5c,0xd4,
  0x44,0x88,0xd7,0x06,0x66,0xf5,0xc0,0xa6,0x79,0xa7,0x0d,0xf6,0x81,0x67,0xea,0x41,
  0xec,0x88,0x5c,0xf7,0xdd,0x88,0x42,0x03,0x88,0x02,0xb5,0x06,0xdc,0x15,0xe0,0x85,
  0x92,0xae,0x8a,0xf5,0xd4,0x05,0x00,0x18,0xb5,0x0f,0x4d,0xca,0x29,0xf2,0x74,0x2a,
  0xba,0x10,0xe9,0xa6,0x9d,0x00,0x08,0xde,0x6e,0xb7,0x16,0xa9,0x44,0x25,0x10,0x98,
  0x06,0xf2,0xc6,0xc2,0x92,0x11,0x14,0xc8,0x0c,0x0d,0x35,0xaf,0x09,0xa6,0xd0,0xbc,
  0x3b,0xe6,0xb5,0xe5,0x3e,0xe0,0xac,0x75,0x9c,0xc3,0x38,0x3f,0x92,0xf1,0x68,0x07,
  0xe1,0xd0,0x11,0x32,0x54,0x66,0x0e,0x8e,0x39,0xb2,0xf6,0xcc,0xbe,0xf4,0xbf,0x1a,
  0x7e,0xdb,0x24,0x68,0x74,0xa2,0x22,0xe1,0x69,0x61,0xb9,0x78,0x50,0x39,0x08,0x62,
  0x07,0x6e,0xda,0x95,0x78,0x38,0x52,0x41,0x5a,0x19,0x8a,0xfb,0x2c,0xe3,0x69,0xb1,
  0x29,0xe4,0x11,0xe8,0x2e,0x0d,0x68,0x74,0x62,0x6a,0xdc,0xda,0x6e,0x3b,0xf2,0x6a,
  0x4b,0x85,0xcc,0x36,0x15,0x77,0x54,0xaa,0x6f,0xf3,0x60,0x01,0x8e,0x1c,0xcc,0x63,
  0xfb,0xdb,0xe7,0xcf,0x1f,0xd9,0x97,0xc1,0xc5,0xd7,0x4e,0x00,0xc2,0xc9,0x72,0x60,
  0x05,0x21,0xff,0x99,0x72,0x14,0xe4,0x3c,0x64,0x02,0xa5,0x9e,0xc9,0x13,0xbc,0xb1,
  0xe4,0x6f,0x6b,0x28,0xd1,0xbf,0xb1,0x08,0x3f,0x98,0xbd,0x13,0x24,0xdb,0xad,0x22,
  0xf8,0x8d,0x55,0x3e,0xf3,0x00,0xd9,0xc4,0xd3,0x29,0xad,0x69,0x69,0x1c,0x1f,0x6a,
  0x38,0x28,0x43,0x24,0xd8,0x3b,0xe7,0x16,0xb2,0x20,0x7a,0x3f,0x1a,0x82,0x0e,0xfe,
  0xaa,0xa1,0x46,0xeb,0xc6,0x30,0x45,0x07,0x06,0x47,0x10,0x11,0x7f,0x2a,0x85,0xa1,
  0x65,0xc2,0x40,0x68,0x8a,0xbd,0x80,0x13,0x25,0x6f,0xac,0x6b,0x93,0xac,0x0f,0x8a,
  0x2c,0x5b,0x8b,0x00,0xcb,0x34,0x57,0xd3,0x48,0x0f,0x55,0xa0,0x3e,0x90,0xf7,0x0e,
  0x93,0x65,0x10,0x96,0x69,0x5e,0x88,0x6d,0x3b,0x59,0xac,0x15,0x67,0xa8,0x73,0xef,
  0xce,0x41,0x6c,0xf6,0x50,0xfe,0xd6,0x7a,0x8c,0xd7,0x35,0x5b,0xc0,0xa1,0xd1,0x09,
  0xcc,0xc9,0x52,0xca,0xf0,0x2c,0x77,0x8e,0x1c,0x2a,0x7d,0x9d,0x9e,0x39,0xad,0x78,
  0x38,0xca,0xf0,0x2b,0xeb,0xf4,0xa4,0x3a,0x57,0x1a,0x3f,0x64,0xee,0x97,0x2f,0x32,
  0x5a,0x5b,0x2d,0xc9,0x9c,0xaf,0xad,0x2f,0x96,0x2a,0xcd,0x70,0x48,0xbe,0x88,0x77,
  0x73,0xf3,0xf6,0x67,0xa4,0x5d,0xd9,0x5e,0xdb,0x42,0xa8,0xea,0x73,0x00,0xab,0xb5,
  0x67,0x4c,0x32,0x96,0xbe,0xb4,0x3a,0xd6,0x4b,0x98,0x5b,0xf0,0xc7,0x8f,0xc5,0xf4,
  0x95,0x8d,0x18,0xde,0x7e,0xc4,0x2d,0x50,0x8a,0x0a,0xe5,0x5b,0x7c,0xf6,0x0b,0x18,
  0x71,0x18,0x70,0xdd,0x0a,0x1c,0xbc,0x46,0x1b,0xc6,0x11,0x0f,0x2f,0x70,0xe4,0x93,
  0x54,0x76,0xc5,0x5a,0x1c,0x91,0xec,0x2d,0x86,0x0a,0x5d,0x95,0x68,0x65,0xa6,0x4c,
  0x28,0xe8,0x8a,0x70,0x48,0x5e,0xe0,0x20,0x30,0xf1,0xeb,0x57,0xcd,0x14,0x3f,0x74,
  0x95,0x43,0x5c,0x82,0xa3,0x1e,0xf9,0x21,0x60,0xa4,0xc4,0xe7,0x7a,0x1e,0x84,0x7e,
  0x2a,0xa2,0x26,0x3e,0x81,0x4e,0x9b,0x12,0xfa,0xcb,0x7d,0x6b,0xf5,0x95,0xc5,0x53,
  0xe2,0xa5,0xf6,0x8c,0x7e,0xee,0x16,0x49,0xb5,0x07,0xae,0x3a,0x17,0x2a,0xaf,0x6e,
  0x5a,0x3e,0x88,0xab,0xe5,0xfb,0xc7,0xe7,0x7d,0xdc,0x33,0xaf,0x68,0xc2,0xfd,0xc8,
  0xf7,0x2b,0x03,0x2b,0x3a,0x18,0x92,0x86,0x6f,0xf9,0x45,0x7e,0x93,0xde,0x32,0xb0,
  0x77,0x27,0x66,0xc2,0x54,0x66,0x2f,0x2d,0xea,0x7b,0x65,0x6e,0x55,0x3c,0x2d,0x2a,
  0xbc,0xe1,0x94,0xa9,0x20,0x41,0xba,0x7f,0xbb,0xf9,0xf0,0x3b,0xc4,0x85,0x14,0x98,
  0x02,0x51,0xb0,0x49,0x6b,0x6c,0xf4,0x51,0x55,0x38,0xf0,0xe0,0x32,0x53,0xd2,0xa1,
  0xc4,0x3c,0x79,0x92,0x8a,0x55,0x10,0x2f,0x33,0x05,0x22,0x53,0x9b,0x7d,0x70,0xb7,
  0x8a,0x52,0x41,0xd4,0xf9,0x1c,0x89,0x07,0xf6,0x81,0xfc,0x6a,0xb3,0xa6,0x6b,0xac,
  0x69,0xbd,0x24,0xfa,0x9e,0x56,0xb1,0x97,0x96,0x6d,0xb5,0xc0,0x5d,0x99,0x02,0xc3,
  0x65,0x28,0x2f,0x79,0x3c,0xb9,0x31,0xf7,0x7d,0x73,0x33,0x9c,0x6a,0xe1,0x97,0x4d,
  0xc7,0x97,0x1b,0x15,0x81,0x41,0x1f,0xd1,0xb6,0x8d,0x33,0xba,0x7a,0x54,0xcb,0x20,
  0xca,0x50,0x00,0x85,0x6d,0x80,0x0c,0xf0,0xdd,0x18,0x10,0x81,0x1e,0xaa,0x89,0xa0,
  0xce,0x7d,0x84,0xae,0x32,0x1f,0xf8,0x1e,0x65,0x35,0xa6,0xd7,0x06,0x4a,0xb6,0x8e,
  0x60,0xe6,0x29,0x76,0x56,0x1f,0x31,0xec,0x33,0x09,0x39,0x44,0x24,0x00,0x9e,0x3a,
  0x77,0xc8,0x09,0xbc,0xb4,0x48,0x06,0x4e,0x0a,0x37,0x70,0xed,0xff,0xb4,0x00,0x01,
  0x44,0x0e,0x36,0x1d,0xde,0x58,0xb2,0x6b,0x02,0x9e,0xd4,0x92,0x22,0x88,0x74,0x2c,
  0x05,0x6c,0x45,0x61,0x06,0xd8,0x95,0xf4,0x76,0x27,0x94,0xa7,0xc7,0x79,0xcd,0x03,
  0x6a,0x8f,0x4b,0xee,0x5e,0x7a,0xd7,0x8c,0xf1,0x29,0x78,0x08,0x76,0x21,0xfb,0x00,
  0xaa,0x5f,0xb3,0x8e,0x97,0x29,0x5b,0xe2,0x1f,0xe9,0xa8,0x4a,0x04,0x9c,0x31,0xf5,
  0x6d,0x3e,0x7f,0xfe,0x97,0x53,0x8b,0x1d,0xef,0x04,0x46,0x43,0xa3,0x8e,0x96,0x0d,
  0x36,0xea,0x83,0xf3,0x6a,0xc0,0xa0,0x8e,0x2d,0xbe,0x00,0xe1,0xf1,0x30,0x5c,0x3b,
  0x18,0x19,0xbe,0xaf,0x06,0xb7,0x46,0xb2,0xd2,0xd9,0x9d,0x70,0xbc,0x60,0x45,0x4e,
  0x95,0x8a,0x29,0x64,0xee,0xf3,0x26,0x70,0xde,0x53,0x35,0xb2,0xbd,0x01,0xa1,0xab,
  0x12,0xba,0xcc,0x1e,0xb7,0x5b,0xcc,0x37,0x21,0x4d,0x20,0x48,0x3b,0x05,0x12,0xd2,
  0x68,0xa4,0x2b,0x6d,0x4a,0x4d,0x72,0x7c,0xc9,0x4b,0xba,0x75,0x97,0x3f,0xf0,0x20,
  0x67,0x53,0x91,0x7b,0xf3,0xa6,0xd5,0x09,0xa2,0x69,0x6c,0xb5,0x36,0x1e,0x87,0xc4,
  0x67,0x08,0xa1,0xa6,0x0d,0xa9,0x6f,0x2a,0xac,0x1d,0xe9,0xd7,0x69,0xea,0xc4,0xf7,
  0x76,0x3e,0x07,0xfd,0x61,0xbf,0x60,0xc8,0x6e,0xa6,0xea,0x3d,0x1f,0x5b,0xbf,0x14,
  0xd6,0x94,0xe8,0x52,0xe7,0x2e,0x03,0xf9,0xdb,0x90,0xfe,0x70,0x44,0x2c,0x49,0x3d,
  0xd5,0x24,0xda,0x9b,0xe3,0x39,0x81,0x4a,0x06,0xf6,0xe2,0xbc,0xf5,0x2e,0x88,0xb0,
  0x13,0x85,0xe1,0xed,0x48,0x18,0xac,0x2a,0x41,0x88,0xf0,0xa4,0x09,0xfe,0x71,0xe9,
  0x63,0x9f,0xce,0x10,0xbf,0xb9,0x94,0x5e,0x7e,0x4b,0x97,0x49,0x6e,0xac,0xc7,0xf7,
  0x3e,0x54,0xb3,0x2f,0x9f,0x0b,0x14,0x4a,0x18,0x73,0xdf,0xb1,0x76,0x3b,0x38,0x1a,
  0x4a,0x7e,0x53,0xe9,0x68,0xec,0xf6,0xa4,0x08,0x21,0xb2,0x89,0xed,0x1f,0xfa,0xeb,
  0x22,0x17,0x4d,0xe5,0x1f,0x9f,0xde,0xdd,0x08,0x9e,0x7a,0xf3,0x8f,0x3c,0xe5,0x8b,
  0x0c,0x78,0x86,0xac,0xaa,0x14,0x80,0x05,0xdb,0x94,0x2c,0xa9,0x81,0x42,0x82,0xc4,
  0xbc,0x9f,0xd8,0x55,0x44,0x6e,0x1a,0x96,0x2a,0x44,0x62,0xc6,0x7d,0x1c,0x50,0x43,
  0xa8,0xc0,0x00,0x97,0xd5,0xc2,0x6f,0x5d,0x2d,0x57,0x85,0x4f,0x64,0x6d,0x16,0x22,
  0x9f,0xc7,0xfe,0xd0,0xfa,0xf8,0xe1,0xe6,0xb3,0x45,0x54,0xb6,0x9e,0xab,0x0c,0x5a,
  0xf4,0x28,0x92,0xa6,0xbd,0xdd,0x96,0xca,0x81,0x6a,0x0a,0xd8,0x31,0x97,0xea,0xe8,
  0xf2,0x73,0x53,0x34,0x78,0xf4,0x49,0x0e,0x48,0x14,0xe4,0x11,0xaa,0xde,0x36,0x37,
  0x9f,0x59,0x1d,0x12,0x68,0xd1,0x63,0x35,0x0d,0x7a,0x74,0x20,0x29,0x92,0x2c,0x2a,
  0x14,0xd0,0xcc,0x33,0x5b,0x66,0x76,0x67,0xef,0x44,0x88,0xef,0x83,0x19,0xc4,0xeb,
  0xca,0xed,0xb9,0xc4,0x93,0x33,0x52,0xcf,0x71,0x9e,0xab,0x84,0xcf,0x21,0x59,0x19,
  0x4b,0x4b,0x5b,0x87,0x22,0x55,0x49,0x40,0x79,0x0a,0x5c,0x64,0x18,0xa0,0xa1,0x2b,
  0x26,0x95,0x37,0x14,0x47,0x9a,0xc2,0x81,0xc8,0x95,0x51,0x73,0x43,0xb6,0x25,0x6a,
  0x7a,0x25,0xf5,0x59,0x6b,0x79,0xd9,0xc2,0xd3,0xee,0x8a,0x1c,0xb3,0x2a,0xb1,0xe2,
  0xc8,0xa3,0x07,0x23,0x2e,0xde,0x1b,0xd5,0x38,0x8c,0x87,0x81,0x77,0xef,0x36,0x6d,
  0x77,0x82,0x86,0x60,0x75,0xe4,0xc4,0xa8,0x12,0xfe,0xca,0xe5,0xc2,0x9d,0xa0,0x2d,
  0x08,0x47,0xb6,0xad,0x55,0x4f,0x6c,0xaf,0xcc,0xab,0xce,0x1b,0x3d,0x28,0x39,0x6d,
  0x1d,0x2b,0xe8,0x9e,0xd1,0x8f,0xab,0x6d,0x6d,0x8f,0x76,0xea,0xb8,0xa3,0x92,0x88,
  0x38,0xa2,0x47,0x87,0x74,0xaa,0x8d,0xd9,0x92,0x32,0x41,0x55,0x6f,0xa8,0x38,0x1a,
  0x01,0x97,0x59,0x86,0xbb,0xd7,0x3f,0x52,0xc9,0xc4,0xfe,0x69,0x23,0xd5,0xfa,0x7b,
  0xc6,0x19,0x49,0x6b,0x4c,0x8a,0x8b,0x06,0x97,0x29,0x89,0xe7,0x90,0xf1,0xe2,0x05,
  0x25,0xc3,0xe9,0xa2,0x69,0xa9,0x17,0x6a,0x64,0x52,0xf5,0x12,0xea,0x21,0xdb,0x96,
  0xb2,0x54,0xc8,0x5b,0x87,0x9c,0xda,0x06,0x8f,0x30,0xc4,0x15,0x3b,0x5b,0x92,0x62,
  0x74,0xbd,0x2a,0xc4,0xa0,0x67,0x29,0x8f,0x0c,0x79,0x49,0x9c,0xe6,0x7f,0xf0,0x30,
  0x80,0x72,0x77,0x8d,0x4e,0xe5,0xb4,0x3c,0x7a,0x7d,0x52,0xbb,0x47,0x49,0x4e,0xb1,
  0xc1,0x41,0x82,0x70,0x0c,0x4e,0xb2,0xf8,0x19,0x52,0xa2,0x26,0x94,0xe8,0x76,0x41,
  0x96,0x64,0x61,0x21,0xa8,0x42,0xa0,0x95,0xd6,0xd9,0xbe,0x26,0xeb,0x29,0x28,0x0d,
  0xa0,0xe0,0x07,0x8e,0xd2,0x03,0x57,0x52,0x61,0xe1,0x60,0xc6,0x07,0xb6,0xf6,0xb3,
  0xfc,0xb3,0xa6,0xa2,0x5b,0x79,0x34,0x06,0xec,0x53,0xa7,0x7a,0x24,0xf2,0xe4,0xe0,
  0x8a,0x8a,0x9a,0x40,0xd6,0x5c,0xaa,0x26,0xd8,0x6e,0x8b,0x16,0xf5,0xd3,0x30,0x92,
  0xbd,0x47,0x61,0xec,0xc3,0xc3,0xce,0x6d,0xb8,0x4c,0x81,0x7a,0x65,0xbb,0xa0,0x28,
  0x32,0x42,0x00,0xeb,0x4e,0xca,0x96,0xf0,0x01,0xdd,0xc2,0x19,0xb7,0x14,0x1c,0x3d,
  0xda,0xc1,0xd6,0x84,0x6e,0x02,0x8f,0x6a,0x73,0x08,0xff,0xc6,0x42,0x2f,0x05,0x21,
  0xb9,0x02,0xa5,0xf6,0x80,0x80,0xf6,0x63,0x0e,0x8e,0xeb,0x76,0x89,0xde,0xd0,0x7c,
  0xcf,0xc3,0x6a,0x29,0x87,0x86,0x90,0xb2,0x7f,0x7e,0x7c,0x0d,0x3d,0x99,0x87,0x62,
  0x54,0xee,0xf7,0x5b,0xe0,0x63,0x9e,0x71,0x43,0xe0,0x90,0xa8,0xd6,0x3a,0xd5,0xea,
  0x94,0xaa,0xcf,0x56,0x39,0xa5,0x6e,0xc6,0x18,0xc1,0x77,0x57,0x56,0xdc,0xfb,0xca,
  0x42,0xe3,0x46,0x63,0xf1,0x80,0x63,0xa4,0x89,0x91,0xd9,0x68,0xdc,0x07,0xd2,0x53,
  0x95,0x9e,0xe2,0x3e,0x98,0x9e,0x22,0xf2,0xf1,0xb5,0x4c,0x03,0x8a,0x4b,0x6a,0x95,
  0xe1,0xa1,0x2b,0xd4,0x56,0x24,0x25,0x77,0x2f,0xd6,0xae,0x6e,0xbf,0xe1,0x9f,0xa3,
  0xb2,0xf8,0x5e,0xf9,0x7d,0x4c,0x2e,0xc8,0x3b,0xac,0x82,0x19,0x87,0xbc,0x00,0x2a,
  0xee,0x20,0xb9,0x8d,0x79,0x0a,0xd9,0x9d,0x8c,0x43,0x07,0xa6,0x9c,0x87,0x34,0xc8,
  0xc5,0x67,0x4c,0x10,0x00,0xa5,0x19,0x87,0xec,0x11,0x60,0x46,0xfe,0xed,0xca,0x88,
  0xb5,0x43,0x9a,0x20,0xc9,0xd0,0xb9,0x2a,0x19,0x64,0xad,0x1a,0xfe,0x84,0x83,0xa0,
  0x93,0x34,0xe9,0xc8,0xe4,0x1c,0xdb,0x2e,0x0a,0x6d,0x86,0xfb,0x14,0x4f,0x07,0x44,
  0xe8,0x82,0x8b,0x52,0x39,0x05,0xe6,0xa7,0x23,0x18,0x02,0x3f,0xb2,0x88,0x57,0xe2,
  0xc7,0x30,0x24,0x5c,0x99,0x1a,0x85,0x52,0x46,0xe2,0x26,0xcc,0x32,0x99,0x02,0x12,
  0x8b,0xed,0xc5,0xa3,0xf0,0xae,0xe3,0xc5,0x02,0x82,0xb7,0xe6,0x6a,0x95,0x72,0x20,
  0xfc,0x20,0xf6,0x9d,0xe4,0x27,0xbe,0xea,0x59,0xcf,0x5f,0xef,0xb1,0xbb,0x94,0x04,
  0x98,0x70,0x1e,0x7e,0x07,0x14,0xd4,0xf3,0xef,0x70,0xab,0xdf,0x66,0x94,0x4f,0x37,
  0xf1,0x35,0x59,0xac,0x1b,0x44,0xfe,0x39,0x58,0x88,0x78,0x99,0x37,0x49,0xa0,0x47,
  0xb7,0xb1,0x8e,0xe0,0xde,0xb5,0xfa,0x17,0xdd,0x2e,0xaa,0xf9,0x7e,0x09,0xfc,0xc5,
  0x02,0xda,0xb1,0x5a,0x84,0x94,0x2e,0x05,0x27,0xaf,0x6f,0xa5,0x97,0x2c,0xef,0x45,
  0xe4,0x5b,0x5f,0x0d,0xf7,0xe1,0xfb,0xbf,0xa0,0xe7,0x7b,0x07,0xd9,0x0c,0x3e,0x62,
  0x96,0xf5,0x32,0x38,0xc5,0x7d,0x9f,0xd8,0xda,0xa0,0xa5,0x81,0xb3,0x19,0xca,0x54,
  0x03,0x4a,0x8a,0xa3,0x58,0x2c,0xfa,0x63,0x11,0xe4,0xab,0xd5,0x2a,0x93,0x04,0x1c,
  0x2b,0xca,0xfc,0x49,0xcf,0xde,0xdf,0x63,0xf7,0xa7,0x36,0x79,0x98,0x0b,0xf4,0x0e,
  0xc5,0x06,0x5e,0x9e,0x86,0xc0,0xfd,0xe7,0xe1,0x3d,0x91,0xed,0xdf,0x91,0x4e,0xc6,
  0x50,0xa9,0x72,0x6a,0x59,0x41,0x60,0x6d,0xaa,0xd1,0x16,0xfe,0xd9,0x23,0xc0,0x8e,
  0x3b,0xea,0x61,0xeb,0xb8,0x43,0xaf,0xc9,0x8f,0x3b,0xf4,0xbf,0xc6,0x38,0xf9,0x2f,
  0x88,0x60,0x7b,0x12,
};
// END GENERATED PORTAL

static void sendPortal(){
  auto *decoder=(tinfl_decompressor*)malloc(sizeof(tinfl_decompressor));
  auto *page=(uint8_t*)malloc(PORTAL_SIZE);
  if(!decoder||!page){free(decoder);free(page);http.send(503,"text/plain","Setup is busy. Try again.");return;}
  tinfl_init(decoder);
  size_t input=sizeof PORTAL_ZLIB, output=PORTAL_SIZE;
  const auto status=tinfl_decompress(decoder,PORTAL_ZLIB,&input,page,page,&output,
      TINFL_FLAG_PARSE_ZLIB_HEADER|TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF);
  free(decoder);
  if(status==TINFL_STATUS_DONE&&input==sizeof PORTAL_ZLIB&&output==PORTAL_SIZE)
    http.sendBytes(200,"text/html; charset=utf-8",page,output);
  else http.send(500,"text/plain","Could not open setup. Restart the node.");
  free(page);
}

static bool readWifi(String &ssid,String &password){
  ssid=http.arg("ssid");password=http.arg("wifi");
  int i=profileIndex(ssid.c_str());
  if(http.arg("reuse")=="1"){
    if(i<0){http.send(400,"text/plain","No saved password for this SSID.");return false;}
    password=String(profiles.entries[i].wifi);
  }
  bool valid=password.length()==0||(password.length()>=8&&password.length()<=63);
  if(password.length()==64){valid=true;for(unsigned j=0;j<64;j++){char c=password[j];if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')||(c>='A'&&c<='F')))valid=false;}}
  if(!ssid.length()||ssid.length()>32||!valid){http.send(400,"text/plain","Invalid Wi-Fi configuration.");return false;}
  if(i<0&&profiles.count>=MAX_PROFILES){http.send(409,"text/plain","Profile list full. Forget a network first.");return false;}
  return true;
}
static void setupHttp(){
  http.on("/",TinyHttp::GET,[](){if(!isSetupClient()){if(isAPClient()&&!natOn){noCache();http.sendHeader("Location",setupURL(),true);http.send(302);}else http.send(404);return;}noCache();sendPortal();});
  http.on("/info",TinyHttp::GET,[](){
    if(!isSetupClient()){http.send(404);return;}noCache();JsonDocument d;d["key"]=keyHex;d["csrf"]=csrf;d["ssid"]=candidate?pending.ssid:cfg.ssid;d["configured"]=configured();d["bootSetup"]=bootWindow;d["savedSSID"]=configured()?String(cfg.ssid):String("");
    d["activeSSID"]=hasIP()?WiFi.SSID():String("");d["canManage"]=canManageProfiles();d["maxProfiles"]=MAX_PROFILES;
    JsonArray saved=d["profiles"].to<JsonArray>();for(unsigned i=0;i<profiles.count;i++)saved.add(profiles.entries[i].ssid);
    d["wifi"]=hasIP()?"associated / DHCP OK":autoScanning?"scanning saved networks":joining?"associating":"not connected";d["ip"]=hasIP()?WiFi.localIP().toString():String("");
    d["probe"]=relayReady?"relay reachable":probeCode==204?"HTTP 204 (not definitive)":probeCode>=200?"portal or HTTP interception possible":probeCode<0?"unreachable / DNS or firewall":"not checked";
    time_t utc=time(nullptr);struct tm clockTm{};char stamp[24]{};
    if(utc>=1700000000&&gmtime_r(&utc,&clockTm)){
      snprintf(stamp,sizeof stamp,"%04d-%02d-%02d %02d:%02d:%02d UTC",
          clockTm.tm_year+1900,clockTm.tm_mon+1,clockTm.tm_mday,clockTm.tm_hour,clockTm.tm_min,clockTm.tm_sec);
      d["clock"]=stamp;
    }
    else d["clock"]="waiting for NTP";d["relay"]=relayReady?"REGISTERED / ONLINE":tunnel?"connecting":"waiting";
    d["relayDetail"]=relayDetail;d["config"]=saveFailed?"save failed":candidate?"pending successful relay":configured()?"stored":"not configured";
    d["canScan"]=!joining&&!hasIP()&&!scanning&&!autoScanning;JsonDocument scans;if(!deserializeJson(scans,scanResults))d["networks"]=scans.as<JsonArrayConst>();
    unsigned live=0;for(auto *p:peers)if(p&&p->stage==4)++live;d["peers"]=live;d["heap"]=ESP.getFreeHeap();
    d["nat"]=natOn?"enabled temporarily":"disabled";d["routing"]=natOn;d["assist"]=hasIP()&&!relayReady&&!saveFailed;d["finish"]=relayReady&&!candidate&&!saveFailed;d["note"]=note;
    String s;serializeJson(d,s);http.send(200,"application/json",s);
  });
  http.on("/save",TinyHttp::POST,[](){
    if(!authorized())return;if(scanning){http.send(409,"text/plain","Wait for Wi-Fi scan to finish, then retry.");return;}
    String s,w,m=http.arg("mode"),p=http.arg("room");
    if(!readWifi(s,w))return;
    if((m!="open"&&m!="locked"&&m!="keep")||(m=="keep"&&!configured())||(m=="locked"&&(p.length()<8||p.length()>64||!printable(p)))){http.send(400,"text/plain","Invalid room configuration.");return;}
    Config c{};c.magic=CFG_MAGIC;memcpy(c.ssid,s.c_str(),s.length());memcpy(c.wifi,w.c_str(),w.length());c.locked=m=="keep"?cfg.locked:m=="locked";
    if(m=="keep"){memcpy(c.salt,cfg.salt,sizeof c.salt);memcpy(c.verifier,cfg.verifier,sizeof c.verifier);}
    else if(c.locked){rng(nullptr,c.salt,sizeof c.salt);if(!passwordKey(p.c_str(),c.salt,c.verifier)){wipe(&c,sizeof c);http.send(500,"text/plain","Password derivation failed");return;}}
    allowPeers=false;pending=c;wipe(&c,sizeof c);candidate=true;wantJoin=true;accepted();
  });
  http.on("/remember",TinyHttp::POST,[](){
    if(!authorized())return;if(!canManageProfiles()){http.send(409,"text/plain","Pause automatic connections in boot setup to edit saved networks.");return;}
    String s,w;if(!readWifi(s,w))return;
    Config c=cfg;memset(c.ssid,0,sizeof c.ssid);memset(c.wifi,0,sizeof c.wifi);
    memcpy(c.ssid,s.c_str(),s.length());memcpy(c.wifi,w.c_str(),w.length());
    bool ok=commitProfile(c);wipe(&c,sizeof c);if(!ok){http.send(500,"text/plain","Profile write failed.");return;}
    // Current selection remains valid, but its stored password may have changed.
    selectProfile((unsigned)profileIndex(cfg.ssid));
    note="Wi-Fi saved for later (not tested).";accepted();
  });
  http.on("/forget",TinyHttp::POST,[](){
    if(!authorized())return;if(!canManageProfiles()||profiles.count<=1){http.send(409,"text/plain","Keep at least one saved network and stop connection attempts first.");return;}
    int i=profileIndex(http.arg("ssid").c_str());if(i<0){http.send(404);return;}
    ProfileStore next=profiles;for(unsigned j=i;j+1<next.count;j++)next.entries[j]=next.entries[j+1];
    wipe(&next.entries[--next.count],sizeof(WifiProfile));
    bool ok=persistProfiles(next);wipe(&next,sizeof next);if(!ok){http.send(500,"text/plain","Profile write failed.");return;}
    int active=profileIndex(cfg.ssid);selectProfile(active<0?0:(unsigned)active);
    autoCount=autoCursor=0;note="Saved Wi-Fi removed.";accepted();
  });
  http.on("/scan",TinyHttp::POST,[](){if(!authorized())return;if(joining||hasIP()||scanning||autoScanning){http.send(409,"text/plain","Scan unavailable while joining or online");return;}wantScan=true;accepted();});
  http.on("/nat",TinyHttp::POST,[](){if(!authorized())return;wantNat=true;accepted();});
  http.on("/stop",TinyHttp::POST,[](){if(!authorized())return;wantStopNat=true;accepted();});
  http.on("/verify",TinyHttp::POST,[](){if(!authorized())return;wantVerify=true;accepted();});
  http.on("/resume",TinyHttp::POST,[](){if(!authorized())return;if(!configured()||wantJoin){http.send(409,"text/plain","Saved configuration unavailable");return;}wantResume=true;accepted();});
  http.on("/finish",TinyHttp::POST,[](){if(!authorized())return;if(!relayReady||candidate||saveFailed){http.send(409,"text/plain","Relay or configuration not ready");return;}wantFinish=true;accepted();});
  http.onNotFound([](){if(!isAPClient()||natOn){http.send(404);return;}noCache();http.sendHeader("Location",setupURL(),true);http.send(302,"text/plain","");});
}
void setup(){
  Serial.begin(115200);WiFi.persistent(false);WiFi.mode(WIFI_STA);
  Serial.println("TTY Node v15: p=reopen setup, s=status, k=private TTY key.");
  if(!prefs.begin("tty-node",false)){Serial.println("NVS unavailable");return;}
  restoreRoute();
  size_t stored=prefs.getBytesLength("seed");bool fresh=stored==0;
  if(stored==32){if(prefs.getBytes("seed",seed,32)!=32){Serial.println("Identity read failed");return;}}
  else if(stored==0){rng(nullptr,seed,32);if(prefs.putBytes("seed",seed,32)!=32){Serial.println("Identity write failed");return;}}
  else{Serial.println("Invalid seed; refusing to replace identity");return;}
  bool identityOK=deriveIdentity();wipe(seed,sizeof seed);
  if(!identityOK){Serial.println("Identity derivation failed");return;}
  fsOK=LittleFS.begin(fresh);if(!fsOK)Serial.println("LittleFS mount failed; chat writes disabled.");
  // A reboot invalidates all old transport sessions. Never reload crypto state.
  if(fsOK){LittleFS.remove("/peers.tmp");LittleFS.remove("/peers.json");File f=LittleFS.open("/peers.json","w");if(f){f.print("[]");f.close();}rosterDirty=true;}

  loadProfiles();setupHttp();
  if(configured()){
    if(startPortal(false)){
      bootWindow=true;bootStarted=millis();
      note="Connect to setup Wi-Fi within 20 seconds to edit the saved configuration.";
      Serial.println("20-second setup window; saved Wi-Fi will then connect automatically.");
    }else startSavedSearch(); // AP failure must not strand a previously configured node.
  }else startPortal(false);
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
      if(startPortal(true)){lastReadyAt=millis();if(bootWindow){bootStarted=lastReadyAt;bootHeld=false;bootEmpty=false;}note="Setup hotspot restarted. Rejoin it and open the printed portal IP.";}
      else Serial.println("Setup hotspot restart failed; send p to retry.");
    }else if(cmd=='s'){
      Serial.printf("Wi-Fi status=%d STA IP=%s channel=%d\n",(int)WiFi.status(),WiFi.localIP().toString().c_str(),(int)WiFi.channel());
      Serial.printf("Probe HTTP=%d clock=%s relay=%s config=%s heap=%lu\n",probeCode,time(nullptr)>=1700000000?"valid":"waiting",relayReady?"REGISTERED":tunnel?"connecting":"waiting",candidate?"pending":configured()?"stored":"none",(unsigned long)ESP.getFreeHeap());
      Serial.printf("Relay detail: %s\n",relayDetail.c_str());
      Serial.printf("Saved Wi-Fi profiles=%u\n",(unsigned)profiles.count);
      if(bootWindow)Serial.printf("Boot setup=%s\n",bootHeld?"held":"20-second window");
      if(portal){Serial.printf("AP clients=%d captive DNS=%s phone routing=%s\n",(int)WiFi.softAPgetStationNum(),dnsOn?"active":"off",natOn?"on":"off");logSetup();}
      else Serial.println("Setup AP closed; send p to reopen.");
    }else if(cmd=='k'){
      Serial.print("Private TTY access key: ");Serial.println(keyHex);
    }
  }
  if(portal)http.handleClient();
  serviceBootSetup();
  if(wantResume&&!wantJoin)resumeSaved();
  if(wantScan){wantScan=false;if(portal&&!joining&&!hasIP()&&!scanning){WiFi.scanDelete();int n=WiFi.scanNetworks(true,true);scanning=n==WIFI_SCAN_RUNNING||n>=0;note=scanning?"Scanning for networks...":"Scan failed; enter SSID manually.";}}
  if(scanning){int n=WiFi.scanComplete();if(n!=WIFI_SCAN_RUNNING){scanning=false;JsonDocument d;JsonArray a=d.to<JsonArray>();for(int i=0;i<n&&i<24;i++){String ssid=WiFi.SSID(i);if(!ssid.length())continue;JsonObject j=a.add<JsonObject>();j["ssid"]=ssid;j["rssi"]=WiFi.RSSI(i);j["open"]=WiFi.encryptionType(i)==WIFI_AUTH_OPEN;}scanResults="";serializeJson(d,scanResults);WiFi.scanDelete();note=n<0?"Scan failed; enter SSID manually.":"Scan complete. Select a network or enter SSID manually.";}}
  if(wantJoin){
    wantJoin=false;wantResume=false;wantNat=wantStopNat=wantFinish=false;
    autoManaged=autoWaiting=false;autoCount=autoCursor=0;candidateEmpty=false;beginJoin();
  }
  serviceSavedSearch();
  if(candidate&&operatorHold())candidateEmpty=false;
  if(wantStopNat){wantStopNat=false;localOnly();note="Phone routing stopped. Rejoin setup Wi-Fi to restore local DNS.";}
  if(wantNat){wantNat=false;if(natOn)natAt=millis();else enablePhoneNAT();}
  if(natOn&&millis()-natAt>=NAT_TIMEOUT){localOnly();note="Phone routing expired. Enable again if authorized and needed.";}
  if(!hasIP()){
    if(hadIP){
      hadIP=false;joinAt=millis();stopTunnel();if(portal)localOnly();
      if(autoManaged&&!candidate){startSavedSearch();delay(2);return;}
      note="Upstream Wi-Fi lost; retrying.";
    }
    if(joining&&(uint32_t)(millis()-joinAt)>=(autoManaged?AUTO_JOIN_TIMEOUT:JOIN_TIMEOUT)){
      if(autoManaged&&!candidate){tryNextSaved();delay(2);return;}
      joining=false;WiFi.setAutoReconnect(false);WiFi.disconnect(false,false);if(!portal)startPortal(false);note="Could not join Wi-Fi. Check credentials and retry.";
    }
    if(candidate&&!joining&&configured()&&candidateDeparted()){resumeSaved();delay(2);return;}
    wantVerify=false;wantFinish=false;delay(5);return;
  }
  if(!hadIP){hadIP=true;joining=true;esp_netif_t *sta=esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");if(sta)esp_netif_set_default_netif(sta);lastIPAt=millis();seenReady=false;lastReadyAt=lastIPAt;probeCode=0;lastProbe=0;lastNtp=0;note="DHCP successful; checking internet and TTY relay.";Serial.printf("Upstream DHCP IP=%s channel=%d\n",WiFi.localIP().toString().c_str(),(int)WiFi.channel());if(portal){fixSubnet();startDNS();logSetup();}}
  if(!relayReady){
    if(lastNtp==0||millis()-lastNtp>=30000){configTime(0,0,"time.cloudflare.com","pool.ntp.org");lastNtp=millis();}
    if(!saveFailed&&time(nullptr)>=1700000000)serviceTransport();
    if(!relayReady&&portal&&(wantVerify||!lastProbe||millis()-lastProbe>=PROBE_PERIOD))probeInternet();
    wantVerify=false;
    // Both initial failures and later portal expiration restore the setup AP.
    if(!relayReady&&(uint32_t)(millis()-lastReadyAt)>=RELAY_TIMEOUT){
      // A relay outage is not a Wi-Fi failure. Keep DHCP and continue route rotation.
      if(!portal&&(candidate||!configured()||routeCacheId.length()!=64))startPortal(true);
      if(candidate&&!operatorHold()&&configured()&&candidateDeparted()){resumeSaved();delay(2);return;}
      note="Relay unavailable. Check upstream authorization, DNS, time or firewall. Phone routing is optional.";
    }
  }else serviceTransport();
  if(relayReady){
    if(!seenReady){rememberRoute();seenReady=true;lastReadyAt=millis();note="TTY ONLINE. Select Finish when ready; setup closes in 5 minutes.";if(natOn)localOnly();}
    if(candidate){
      if(commitProfile(pending)){
        cfg=pending;wipe(&pending,sizeof pending);candidate=false;saveFailed=false;autoManaged=true;
        autoCount=autoCursor=0;WiFi.setAutoReconnect(false);
        lastReadyAt=millis();note="TTY ONLINE. Wi-Fi profile saved. Finish or setup closes in 5 minutes.";
        Serial.printf("Configuration saved; %u Wi-Fi profiles.\n",(unsigned)profiles.count);
      }
      else {saveFailed=true;note="Relay reachable but configuration could not be saved. Retry provisioning; hotspot stays open.";stopTunnel();}
    }
    if(relayReady&&!candidate&&!saveFailed)allowPeers=true;
    if(portal&&!candidate&&!saveFailed&&(wantFinish||millis()-lastReadyAt>=FINISH_GRACE))closePortal();
    if(!portal)lastReadyAt=millis();
  }else if(seenReady){seenReady=false;lastReadyAt=millis();}
  wantFinish=false;
  for(auto *p:peers)if(p&&p->id[0]&&millis()-p->last>(p->stage<4?90000u:180000u))drop(*p);
  delay(2);
}

// Arduino's TLS client links the complete Mbed TLS error text table when
// logging a failure. Keep the numeric code and the existing TLS checks.
extern "C" __attribute__((weak)) void mbedtls_strerror(int code, char *out, size_t length) {
  if(out&&length)snprintf(out,length,"Mbed TLS error %d",code);
}
