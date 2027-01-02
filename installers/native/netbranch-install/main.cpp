// main.cpp|installers/native/netbranch-install/main.cpp|rev 4.4.0
#include "schema.hpp"

#include <openssl/evp.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <filesystem>
#include <iostream>
#include <map>
#include <set>
#include <stdexcept>
#include <string_view>

namespace fs = std::filesystem;
using namespace std::string_literals;
using Args = std::vector<std::string>;

namespace {
void require(bool test, const std::string& message) {
    if (!test) throw std::invalid_argument(message);
}

struct FD {
    int fd;
    explicit FD(int value) : fd(value) { require(fd>=0, "cannot open private file or directory"); }
    FD(const FD&) = delete;
    FD& operator=(const FD&) = delete;
    ~FD() { close(fd); }
};

void verify_path(const fs::path& p, bool publishing=false) {
    require(p.is_absolute() && p.lexically_normal()==p && p.has_filename() &&
        p.string().find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_./-+")==std::string::npos,
        "use a canonical absolute path");
    for (fs::path dir=p.parent_path(); dir!="/";dir=dir.parent_path()) {
        struct stat st{};
        require(lstat(dir.c_str(),&st)==0 && S_ISDIR(st.st_mode) && (st.st_uid==0 || st.st_uid==geteuid()) &&
            (!(st.st_mode&0022)||(!publishing&&(st.st_mode&S_ISVTX))),
            "use a trusted private parent directory");
    }
}

std::string read_private(const fs::path& p) {
    verify_path(p);
    FD f(open(p.c_str(),O_RDONLY|O_NONBLOCK|O_CLOEXEC|O_NOFOLLOW));
    struct stat st{};
    require(fstat(f.fd,&st)==0 && S_ISREG(st.st_mode) && st.st_nlink==1 &&
        st.st_uid==geteuid() && ((st.st_mode&07777)==0600 || (st.st_mode&07777)==0400) &&
        st.st_size>=0 && st.st_size<65536, "use a single regular input owned by the installer user, mode 0600");
    std::string text(static_cast<std::size_t>(st.st_size),'\0');
    std::size_t done=0;
    while (done<text.size()) {
        auto n=read(f.fd,text.data()+done,text.size()-done);
        if(n<0 && errno==EINTR) continue;
        require(n>0,"cannot read private input");
        done+=static_cast<std::size_t>(n);
    }
    return text;
}

void write_private(const fs::path& p,const std::string& data) {
    require(data.size()<65536,"generated file is too large");
    FD f(open(p.c_str(),O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC|O_NOFOLLOW,0600));
    if(!geteuid()) require(fchown(f.fd,0,0)==0,"cannot set file owner");
    std::size_t offset=0;
    while (offset<data.size()) {
        auto n=write(f.fd,data.data()+offset,data.size()-offset);
        if (n<0 && errno==EINTR) continue;
        require(n>0,"cannot write private file");
        offset+=static_cast<std::size_t>(n);
    }
    require(fsync(f.fd)==0,"cannot synchronize private file");
}

// New recipe and private inputs are prepared on the destination filesystem.
// Only a complete, validated recipe is published. Earlier files survive errors.
struct Scratch {
    fs::path path;
    bool keep=false;
    explicit Scratch(const fs::path& base) {
        auto pattern=base.string()+"-XXXXXX";
        require(mkdtemp(pattern.data())!=nullptr,"cannot allocate private staging directory");
        path=pattern;
    }
    ~Scratch() {
        std::error_code ignored;
        if(!keep) fs::remove_all(path,ignored);
    }
};

// Direct terminal I/O keeps visible enrollment values out of redirected
// stdout, stderr and JSON. Never fall back to a pipe for a private prompt.
std::string question(const std::string& label,const std::string& fallback="",bool secret=false) {
    FD tty(open("/dev/tty",O_RDWR|O_CLOEXEC|O_NOCTTY|O_NOFOLLOW));
    termios original{};
    require(tcgetattr(tty.fd,&original)==0,"configuration requires a terminal");
    auto visible=original;
    visible.c_lflag|=ECHO|ICANON;
    auto show=[&](std::string_view text){
        while(!text.empty()){
            auto n=write(tty.fd,text.data(),text.size());
            if(n<0&&errno==EINTR) continue;
            require(n>0,"cannot write terminal prompt");
            text.remove_prefix(static_cast<std::size_t>(n));
        }
    };
    auto line=[&](std::string_view prompt){
        std::array<char,4096> data{};
        require(tcsetattr(tty.fd,TCSANOW,&visible)==0,"cannot enable terminal echo");
        ssize_t n;
        try {
            show(prompt);
            n=read(tty.fd,data.data(),data.size());
        } catch(...) {
            tcsetattr(tty.fd,TCSANOW,&original);
            throw;
        }
        require(tcsetattr(tty.fd,TCSANOW,&original)==0,"cannot restore terminal input");
        require(n>0&&static_cast<std::size_t>(n)<data.size()&&data[n-1]=='\n',
                "input ended or was too long");
        return std::string(data.data(),static_cast<std::size_t>(n-1));
    };
    if(secret) show("Visible input. Stop terminal recording before pasting.\n");
    auto prompt=label+(fallback.empty()||secret?"":" ["+fallback+"]")+": ";
    for(;;){
        auto answer=line(prompt);
        if(answer.empty()) return fallback;
        if(answer==line("Repeat the same value: ")) return answer;
        show("Entries differ. Enter both values again.\n");
    }
}

void ask(nb::Settings& s,const std::string& key,const std::string& label,bool secret=false,bool optional=false) {
    auto& f=s.at(key);
    if(f.supplied&&(optional||!std::holds_alternative<std::string>(f.value)||!s.text(key).empty())) return;
    if(auto p=std::get_if<bool>(&f.value)) {
        std::string v=question(label,*p?"yes":"no");
        require(v=="yes"||v=="y"||v=="no"||v=="n","answer yes or no for "+key);
        *p=v=="yes"||v=="y";
    } else if(auto n=std::get_if<std::int64_t>(&f.value)){
        auto input=question(label,std::to_string(*n));
        auto end=input.data()+input.size();
        auto [next,err]=std::from_chars(input.data(),end,*n);
        require(err==std::errc{}&&next==end,"enter a number for "+key);
    } else {
        s.text(key)=question(label,s.text(key),secret);
    }
}

void guide(nb::Settings& s,bool site_action,const std::string& coordinator) {
    const bool central=s.text("role")=="central";
    auto replace=[&](const std::string& key, const std::string& example){
        if(s.at(key).supplied && s.text(key)==example) s.text(key).clear();
    };
    if(central){
        replace("public_url","https://connect.example.org");
        replace("issuer","https://login.example.org");
        replace("email","ops@example.org");
        replace("zerossl_eab_kid","example-eab-id");
        replace("zerossl_eab_hmac",std::string(43,'A'));

        if(!site_action){
            if(s.text("public_url").empty()){
                s.text("public_url")=coordinator;
                s.at("public_url").supplied=false;
            }
            ask(s,"public_url","Public coordinator HTTPS origin");
            ask(s,"site","Central site number, 0 for A or 1 for B");
            ask(s,"all_to_all","Permit communication among all enrolled peers?");
            ask(s,"https_mode","HTTPS owner, auto for Caddy or existing for your proxy");
            if(s.text("https_mode")=="auto"){
                ask(s,"email","ZeroSSL ACME contact email");
                ask(s,"zerossl_eab_kid","ZeroSSL EAB key ID");
                ask(s,"zerossl_eab_hmac","ZeroSSL EAB HMAC key",true);
                ask(s,"caddy_source_zip","Absolute Caddy source ZIP path, blank for default cache or download",false,true);
            }
            ask(s,"dns_enabled","Configure authoritative PowerDNS on this central host?");
        }
        if(s.flag("dns_enabled")){
            replace("pg_host","pg-writer.internal");
            ask(s,"dns_site_count","Number of LAN sites including the two central hosts");
            ask(s,"pg_host","Shared writable PostgreSQL endpoint on the database certificate");
            ask(s,"pg_port","PostgreSQL TCP port");
            ask(s,"pg_database","Dedicated PowerDNS database");
            ask(s,"pg_user","Database role for PowerDNS");
            ask(s,"pg_ca","Absolute path to the PostgreSQL CA bundle");
            ask(s,"pg_password","PowerDNS PostgreSQL password",true);
        }
        if(site_action) return;
        if(!s.flag("dns_enabled")){
            ask(s,"pg_host","PostgreSQL writer name on the certificate");
            ask(s,"pg_port","PostgreSQL TCP port");
            ask(s,"pg_ca","Absolute path to the PostgreSQL CA bundle");
        }
        ask(s,"mesh_database","Coordinator database");
        ask(s,"mesh_user","Coordinator runtime login");
        ask(s,"mesh_password","Coordinator runtime password",true);
        ask(s,"mesh_owner","Migration login, blank if the schema is current",false,true);
        if(!s.text("mesh_owner").empty()) ask(s,"mesh_owner_password","Migration login password",true);
        ask(s,"pg_hostaddr","Writer IPv4, blank for DNS",false,true);
        ask(s,"issuer_ca_file","Issuer CA file, blank for system trust",false,true);
        if(s.number("site")==1) ask(s,"ha_seed_directory","Private directory with A's shared mesh keys");
    } else {
        replace("coordinator","https://connect.example.org");
        ask(s,"endpoint","Local IPv4:UDP port, blank for automatic selection",false,true);
        ask(s,"label","Device label, blank for hostname",false,true);
        ask(s,"ca_file","Coordinator CA file, blank for system trust",false,true);
        if(s.text("coordinator").empty() && s.text("invitation_file").empty()) {
            // Blank has always selected the private NBI1 prompt. Preserve that choice.
            ask(s,"coordinator","Coordinator HTTPS origin, type default for "+coordinator+", blank for a server invitation");
            if(s.text("coordinator")=="default") s.text("coordinator")=coordinator;
        }
        if(!s.text("invitation_file").empty()||s.text("coordinator").empty())
            ask(s,"gateway_site","Gateway site number, -1 for ordinary server or 0 through 254 with a site invitation");
    }
    if(s.text("source_cache").empty()) ask(s,"dependencies","System prerequisites, apt or offline");
    ask(s,"go_bin","Absolute path to Go 1.26.10 or 1.26.12");
    ask(s,"source_cache","Local Go file proxy directory, blank for online APT builds",false,s.text("dependencies")!="offline");
}

// Decode the issuer carried by WAV1 and the coordinator carried by NBI1.
// Re-encoding rejects alternate spellings and nonzero padding bits.
std::string decode(std::string part) {
    require(!part.empty()&&part.size()<=380&&part.size()%4!=1&&
            part.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")==part.npos,
            "invalid enrollment encoding");
    std::replace(part.begin(),part.end(),'-','+');
    std::replace(part.begin(),part.end(),'_','/');
    const auto pad=(4-part.size()%4)%4;
    part.append(pad,'=');
    std::array<unsigned char,384> raw{},canonical{};
    int n=EVP_DecodeBlock(raw.data(),reinterpret_cast<const unsigned char*>(part.data()),static_cast<int>(part.size()));
    require(n>static_cast<int>(pad),"invalid enrollment length");
    n-=static_cast<int>(pad);
    int size=EVP_EncodeBlock(canonical.data(),raw.data(),n);
    require(std::string_view(reinterpret_cast<char*>(canonical.data()),static_cast<std::size_t>(size))==part,
            "noncanonical enrollment encoding");
    return std::string(reinterpret_cast<char*>(raw.data()),static_cast<std::size_t>(n));
}

bool enrollment(nb::Settings& s,const fs::path& folder,bool interactive) {
    bool central=s.text("role")=="central";
    auto& path=s.text(central?"pairing_file":"invitation_file");
    if (!central&&path.empty()&&!s.text("coordinator").empty()) return false;
    std::string prefix=central?"WAV1":"NBI1";
    bool present=!path.empty() && fs::symlink_status(path).type()!=fs::file_type::not_found;
    std::string token;
    if(present){
        token=read_private(path);
        if(token.ends_with('\n')) token.pop_back();
        if(interactive&&token.ends_with(".AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")) present=false;
    }
    if(!present){
        if(interactive) token=question("Paste "+prefix+" enrollment string","",true);
        else {require(path.empty(),"missing enrollment input file");return false;}
    }
    auto delimiter=token.find('.',5);
    require(token.starts_with(prefix+".") && delimiter!=token.npos &&
        decode(token.substr(delimiter+1)).size()==32,"expected a single "+prefix+" enrollment line");
    auto decoded=decode(token.substr(5,delimiter-5));
    auto& target=s.text(central?"issuer":"coordinator");
    require(target.empty()||decoded==target,"enrollment origin mismatch");
    target=decoded;
    if(!present){
        path=(folder/(central?"wave.link":"build.invite")).string();
        write_private(path,token+"\n");
    }
    return !present;
}

void validate(nb::Settings& s,bool complete,bool site_action) {
    std::vector<std::string> missing;
    auto need=[&](const std::string& key){ if(s.text(key).empty()) missing.push_back(key); };
    if(!site_action){
        need("go_bin");
        if(!s.text("source_cache").empty()) s.text("dependencies")="offline";
        if(complete&&s.text("dependencies")=="offline") need("source_cache");
    }
    if(s.text("role")=="central"){
        if(!site_action){
            if(complete){
                for(const auto* key:{"pg_host","pg_ca","mesh_database","mesh_user","mesh_password"}) need(key);
                if(!s.text("mesh_owner").empty()) need("mesh_owner_password");
                if(s.number("site")==1) need("ha_seed_directory");
            }
            need("pairing_file");
            need("public_url");
            if(s.text("https_mode")=="auto"){
                need("email"); need("zerossl_eab_kid"); need("zerossl_eab_hmac");
            }
            require(s.text("network")=="100.64.0.0/10","use the default private network");
        }
        require(s.number("site")>=0&&s.number("site")<=1&&s.number("dns_site_count")>=2&&
                s.number("dns_site_count")<=255,"invalid site selection");
        require(s.number("pg_port")>0&&s.number("pg_port")<=65535,"invalid PostgreSQL port");
        require(!site_action||s.flag("dns_enabled"),"site operations require DNS");
        if(complete&&s.flag("dns_enabled")){
            for(const auto* key:{"pg_host","pg_database","pg_user","pg_ca","pg_password"}) need(key);
        }
    } else {
        if(s.text("coordinator").empty()) missing.emplace_back("coordinator or invitation_file");
        auto site=s.number("gateway_site");
        require(site==-1 || (site>=0 && site<=254 && !s.text("invitation_file").empty()),
                "gateway_site requires a matching machine invitation and a site from 0 to 254");
    }
    if(!missing.empty()){
        std::string message="missing required inputs: ";
        for(const auto& key:missing) message+=key+", ";
        throw std::invalid_argument(message.substr(0,message.size()-2));
    }
}

int helper(const std::string& file,Args args,const fs::path& output={}){
    const auto root=fs::canonical("/proc/self/exe").parent_path().parent_path();
    auto script=root/file;
    require(fs::is_regular_file(script),"run the installer from a complete source checkout");
    args.insert(args.begin(),{"/usr/bin/python3","-IB",script.string()});
    std::vector<char*> argv;
    for(auto& arg:args) argv.push_back(arg.data());
    argv.push_back(nullptr);
    auto pid=fork();
    require(pid>=0,"cannot run service helper");
    if(!pid){
        if(!output.empty()){
            const int flags=output=="/dev/null"?O_WRONLY:O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW;
            int out=open(output.c_str(),flags,0600);
            if(out<0||dup2(out,STDOUT_FILENO)<0) _exit(126);
            if(out!=STDOUT_FILENO) close(out);
        }
        char path[]="PATH=/usr/sbin:/usr/bin:/sbin:/bin";
        char* environment[]={path,nullptr};
        execve(argv.front(),argv.data(),environment);
        _exit(127);
    }
    int status=0;
    while(waitpid(pid,&status,0)==-1) require(errno==EINTR,"service helper wait failed");
    return WIFEXITED(status)?WEXITSTATUS(status):5;
}

struct Options {
    std::string action, role, site_number;
    fs::path config,output,request,handoff,release,review;
    bool interactive=isatty(STDIN_FILENO),json=false,companion=false;

    Options(int argc,char** argv): action(argv[1]) {
        const bool status=action=="status";
        if(status) action="source-status";
        const std::set<std::string> actions={"prepare","install","configure-source","render","plan","stage","central","join",
            "source-status","upgrade","rollback","repair","resume-install","migrate","migrate-coordinator","reserve-site","enroll-site","enroll-central","export-hosts"};
        require(actions.contains(action),"unknown action, see --help");
        // Both forms share the validation below. Positional commands consume
        // only reviewed files, except prepare which owns the questionnaire.
        int i=2;
        auto operand=[&]{ return i<argc && !std::string_view(argv[i]).starts_with('-'); };
        auto take=[&]{
            require(operand()&&argv[i][0],"missing input or output, see --help");
            return argv[i++];
        };
        const bool compact=status || action=="prepare" || action=="install" || operand();
        if(compact){
            interactive=interactive && action=="prepare";
            if(action=="prepare" && operand() && (std::string_view(argv[i])=="central" ||
                                                  std::string_view(argv[i])=="join")) role=take();
            if(action=="upgrade") release=take();
            else if(!status){
                require(action=="prepare" || action=="install" || action=="plan" || action=="stage" ||
                        action=="render" || action=="resume-install" || action=="migrate-coordinator" ||
                        site(),"this action requires named arguments, see --help");
                config=take();
                if(action=="enroll-central") handoff=take();
                if(action=="reserve-site"||action=="enroll-site") request=take();
                if(action=="export-hosts") site_number=take();
                if(action=="render"||action=="export-hosts") output=take();
                if(action=="migrate-coordinator" || (action=="install" && operand())) release=take();
            }
        }
        std::set<std::string> seen;
        for(;i<argc;i++){
            std::string key=argv[i];
            require(seen.insert(key).second,"duplicate argument");
            if(key=="--non-interactive"){interactive=false;continue;}
            if(key=="--json"){json=true;continue;}
            if(key=="--companion"&&action!="migrate"){companion=true;continue;}
            require(!compact,"unexpected argument after positional inputs, see --help");
            if(action=="migrate"){
                if(key=="--plan"||key=="--apply")continue;
                require(key=="--config"||key=="--output"||key=="--review",
                        "migrate accepts only a migration recipe, review and output path");
            }
            require(i+1<argc,"missing argument value");
            const char* value=argv[++i];
            if(key=="--config")config=value;
            else if(key=="--review"&&action=="migrate")review=value;
            else if(key=="--release")release=value;
            else if(key=="--role")role=value;
            else if(key=="--output")output=value;
            else if(key=="--request")request=value;
            else if(key=="--handoff")handoff=value;
            else if(key=="--site")site_number=value;
            else throw std::invalid_argument("unknown argument");
        }
        if(action=="migrate"){
            require(geteuid()==0,"use sudo for migration");
            const bool apply=seen.contains("--apply");
            require(apply!=seen.contains("--plan"),"select exactly one of --plan or --apply");
            require(apply==seen.contains("--review") && apply==!review.empty(),
                    "only migrate --apply requires --review /absolute/review.json");
            require(config.extension()==".toml"&&!output.empty(),"provide --config /absolute/legacy.toml and --output");
            verify_path(config);
            verify_path(output,true);
            if(apply) verify_path(review);
            require(config!=output && config!=review && output!=review,
                    "keep legacy inputs, review and staging output separate");
            return;
        }
        if(action=="central"||action=="join"){
            require(role.empty()||role==action,"role and action disagree");
            role=action;
        }
        bool exporting=action=="export-hosts";
        require(exporting==!site_number.empty(),"export-hosts requires --site 0 through 254");
        require((action=="render"||exporting)==!output.empty(),"render and export-hosts require --output");
        if(!output.empty())require(output.is_absolute(),"use an absolute destination");
        require((action=="enroll-central")==!handoff.empty(),"enroll-central requires --handoff");
        require((action=="reserve-site"||action=="enroll-site")==!request.empty(),"reserve-site and enroll-site require --request");
        if(site()){
            require(role.empty()||role=="central","site commands require a central recipe");
            role="central";
            if(!request.empty())verify_path(request,true);
            if(!handoff.empty())verify_path(handoff/"hosts.json",true);
            require(!json,"site administration returns a human-readable receipt");
        }
        const bool lifecycle=action=="upgrade"||action=="rollback"||action=="repair";
        require(!companion || lifecycle || action=="source-status" || action=="join" ||
                action=="install" || action=="resume-install",
                "--companion selects the optional local agent on a central host");
        const bool must_stage=action=="upgrade"||action=="migrate-coordinator";
        require((!must_stage || !release.empty()) && (release.empty() ||
                (release.is_absolute() && (must_stage || action=="install" || action=="central" || action=="join"))),
                "use an absolute --release directory for upgrade, migrate-coordinator or staged deployment");
        require(!lifecycle || role.empty(),"the installed receipt selects the role");
        require((action!="source-status"&&!lifecycle)==!config.empty(),"choose --config /absolute/file.toml for this action");
        if(action=="configure-source")require(!role.empty(),"configure-source requires --role central or join");
        if(action!="plan"&&action!="render")require(geteuid()==0,"use sudo for this operation");
    }

    bool site()const{return action=="reserve-site"||action=="enroll-site"||action=="enroll-central"||action=="export-hosts";}
};

int run(const Options& opts) {
    if(opts.action=="migrate"){
        // Planning consumes a separate inventory. Never prompt for enrollment
        // credentials or pass legacy fields through the live v6 recipe parser.
        Args args{opts.review.empty()?"--plan":"--apply","--config",opts.config.string(),
                  "--output",opts.output.string(),"--non-interactive"};
        if(!opts.review.empty()) args.insert(args.end(),{"--review",opts.review.string()});
        if(opts.json) args.emplace_back("--json");
        return helper("migration.py",args);
    }
    const bool preparing=opts.action=="prepare";
    const bool configuring=preparing||opts.action=="configure-source";
    const bool installing=opts.action=="install";
    if(opts.action=="upgrade"||opts.action=="rollback"||opts.action=="repair"){
        Args args{opts.action};
        if(opts.companion) args.emplace_back("--companion");
        if(opts.action=="upgrade") args.insert(args.end(),{"--release",opts.release.string()});
        if(opts.json) args.emplace_back("--json");
        return helper("release.py",args);
    }
    if(opts.action=="source-status"){
        Args args{opts.action};
        if(opts.companion) args.emplace_back("--companion");
        if(opts.json)args.emplace_back("--json");
        return helper("source.py",args);
    }
    const auto& dest=opts.config;
    verify_path(dest,configuring);
    require(dest.extension()==".toml","configuration must be a TOML file");
    bool exists=fs::symlink_status(dest).type()!=fs::file_type::not_found;
    require(exists||configuring||opts.interactive,"configuration is missing, use configure-source first");
    auto original=exists?read_private(dest):""s;
    // install accepts no role override. The typed recipe is authoritative.
    auto settings=nb::parse(original,opts.role);
    const auto& action=installing?settings.text("role"):opts.action;
    require(!opts.companion || settings.text("role")=="join","only a join recipe can be a companion");
    if(opts.action=="enroll-central"&&!settings.at("site").supplied){
        require(opts.interactive,"set the central site number in the recipe");
        ask(settings,"site","Central site number, 0 for A or 1 for B");
    }
    const auto coordinator="https://connect."+settings.text("public_domain");
    if(opts.interactive) guide(settings,opts.site(),coordinator);
    else if(settings.text("role")=="central"){
        if(!settings.at("public_url").supplied) settings.text("public_url")=coordinator;
    } else if(!settings.at("coordinator").supplied && settings.text("invitation_file").empty()){
        // Never compare a machine invitation to an inferred workstation default.
        settings.text("coordinator")=coordinator;
    }

    Scratch scratch(configuring?dest.parent_path()/("."+dest.stem().string()+".inputs"):
                    fs::path(geteuid()?"/tmp/nb-recipe":"/run/nb-recipe"));
    bool saved_token=!opts.site()&&enrollment(settings,scratch.path,opts.interactive);
    const bool deploying=action=="central"||action=="join";
    validate(settings,configuring||opts.site()||deploying,opts.site());
    const auto recipe=scratch.path/"installer.toml";
    write_private(recipe,settings.serialize());

    if(opts.site()){
        if(opts.action=="enroll-central"){
            return helper("dns.py",{"enroll-central","--config",recipe.string(),"--handoff",opts.handoff.string()});
        }
        if(opts.action=="export-hosts"){
            require(opts.output!=dest,"keep the central recipe and host export separate");
            return helper("dns.py",{"export","--config",recipe.string(),"--site",opts.site_number,
                                    "--output",opts.output.string()});
        }
        Args args{opts.action=="reserve-site"?"reserve":"enroll","--config",recipe.string(),"--request",opts.request.string()};
        require(dest!=opts.request,"keep site and central settings separate");
        if(!opts.interactive) args.emplace_back("--non-interactive");
        return helper("dns.py",args);
    }
    if(configuring || installing){
        // Exercise the selected DNS, edge and endpoint renderers before
        // publication or system changes, even with a hand-written recipe.
        auto preview=scratch.path/"trial";
        int rc=helper("source.py",{"render","--config",recipe.string(),"--output",preview.string(),"--non-interactive"},"/dev/null");
        if(rc) return rc;
        fs::remove_all(preview);
    }
    std::string plan;
    if(preparing || opts.action=="stage" || deploying){
        Args args{"plan","--config",recipe.string(),"--non-interactive"};
        if(preparing && opts.json) args.emplace_back("--json");
        // Hold the plan until the recipe it describes has been published.
        auto report=scratch.path/"plan";
        int rc=helper("source.py",args,preparing?report:fs::path("/dev/null"));
        if(rc) return rc;
        if(preparing){
            plan=read_private(report);
            fs::remove(report);
        }
    }
    if(configuring){
        FD parent(open(dest.parent_path().c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC));
        require(flock(parent.fd,LOCK_EX|LOCK_NB)==0,"another configuration is being published");
        if(exists){
            require(read_private(dest)==original,"settings changed while prompting, retry");
            fs::rename(recipe,dest);
        } else {
            fs::create_hard_link(recipe,dest);
            fs::remove(recipe);
        }
        scratch.keep=saved_token;
        require(fsync(parent.fd)==0,"cannot synchronize recipe directory");
        if(preparing) std::cout<<plan;
        else if(opts.json) std::cout<<"{\"state\":\"configured\",\"role\":\""<<settings.text("role")<<"\",\"config\":\""<<dest.string()<<"\"}\n";
        else std::cout<<"Configured "<<settings.text("role")<<" in "<<dest.string()<<"\n";
        return 0;
    }

    Args args{action,"--config",recipe.string(),"--non-interactive"};
    if(opts.companion)args.emplace_back("--companion");
    if(!opts.release.empty())args.insert(args.end(),{"--release",opts.release.string()});
    if(opts.action=="render")args.insert(args.end(),{"--output",opts.output.string()});
    if(opts.json)args.emplace_back("--json");
    return helper("source.py",args);
}
}

int main(int argc,char** argv) {
    umask(0077);
    if(argc<2||std::string_view(argv[1])=="--help"){
        std::cout<<"NetBranch source installer 4.4.0\n"
            "Short commands use absolute paths. Only prepare prompts for missing answers.\n"
            "  prepare [central|join] RECIPE     configure, trial-render and show the plan\n"
            "  install RECIPE [RELEASE]         verify, deploy the declared role and check health\n"
            "  plan RECIPE | render RECIPE OUTPUT | stage RECIPE | status\n"
            "  reserve-site|enroll-site RECIPE REQUEST | enroll-central RECIPE HANDOFF\n"
            "  export-hosts RECIPE SITE OUTPUT | resume-install RECIPE\n"
            "  upgrade RELEASE | migrate-coordinator RECIPE RELEASE\n"
            "Supply the role for new recipes. Review the plan before running install.\n"
            "Named commands and recovery options\n"
            "  configure-source --role central|join --config /root/recipe.toml\n"
            "  plan|stage|central|join --config /root/recipe.toml\n"
            "  render --config /root/recipe.toml --output /root/new-directory\n"
            "  enroll-central --config /root/central.toml --handoff /root/site-0\n"
            "  export-hosts --config /root/central.toml --site 42 --output /root/cedar/hosts.tsv\n"
            "  reserve-site|enroll-site --config /root/central.toml --request /root/cedar.toml\n"
            "  upgrade --release /netbranch-build/releases/<uuid>\n"
            "  rollback | repair\n"
            "  central | join --config /absolute/recipe.toml [--release /netbranch-build/releases/<uuid>]\n"
            "  resume-install --config /absolute/original.toml\n"
            "  migrate-coordinator --config /absolute/central.toml --release /netbranch-build/releases/<uuid>\n"
            "  migrate --plan --config /root/legacy.toml --output /root/review.json\n"
            "  migrate --apply --config /root/legacy.toml --review /root/review.json --output /root/new-staging-dir\n"
            "  source-status\n"
            "  --companion selects a local agent on a central host for join, resume-install, status or transitions\n"
            "Use --non-interactive to require file inputs. --json applies to source commands.\n";
        return argc<2?2:0;
    }
    try {
        return run(Options(argc,argv));
    } catch (const std::invalid_argument& e) {
        std::cerr<<"Installation stopped: "<<e.what()<<"\n";
    } catch (const std::exception&) {
        std::cerr<<"Installation stopped. Verify file paths, disk space and ownership.\n";
    }
    return 2;
}
