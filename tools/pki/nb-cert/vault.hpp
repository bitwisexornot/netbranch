// vault.hpp|tools/pki/nb-cert/vault.hpp|rev 1.0.0
#pragma once
#include "pki.hpp"
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#include <filesystem>
#include <vector>
#include <algorithm>

namespace nb {
namespace fs=std::filesystem;
struct Fd {
    int fd;
    explicit Fd(int v):fd(v) { require(v>=0, "file open failed"); }
    ~Fd(){ ::close(fd); }
    Fd(const Fd &)=delete;
};
inline string read_file(const fs::path &path, bool private_file = true) {
    Fd fd(open(path.c_str(),O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC));
    struct stat st{};
    require(fstat(fd.fd,&st)==0 && S_ISREG(st.st_mode) && st.st_size>0 && st.st_size<=16384 &&
            (!private_file || (st.st_uid==geteuid() && (st.st_mode&07777)==0600 && st.st_nlink==1)),
            "expected bounded file, private files require mode 0600 and sole owner");
    string s(size_t(st.st_size), '\0');
    require(read(fd.fd,s.data(),s.size())==st.st_size,"short read");
    return s;
}
struct Vault {
    fs::path dir;
    Fd lock;
    static int acquire(const fs::path &d, bool create) {
        if (create) require(mkdir(d.c_str(),0700)==0,"select a fresh directory");
        return open(d.c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    }
    explicit Vault(const fs::path &d, bool create=false):dir(d),lock(acquire(dir,create)) {
        struct stat st{};
        require(fstat(lock.fd,&st)==0 && st.st_uid==geteuid() && (st.st_mode&07777)==0700 &&
                flock(lock.fd,LOCK_EX|LOCK_NB)==0,"expected an available owner-only directory (0700)");
        dir=fs::path("/proc/self/fd")/std::to_string(lock.fd);
    }
    string get(const string &file) const { return read_file(dir/file); }
    void put(const string &file, const string &s) const {
        std::array<unsigned char,16> b{};
        require(RAND_bytes(b.data(),int(b.size()))==1);
        auto temp = dir/(".new-"+hex(b.data(),b.size()));
        Fd f(open(temp.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600));
        auto n=write(f.fd,s.data(),s.size());
        int rc=n==ssize_t(s.size()) && fsync(f.fd)==0 ?
            renameat2(AT_FDCWD,temp.c_str(),AT_FDCWD,(dir/file).c_str(),RENAME_NOREPLACE) : -1;
        if (rc!=0) unlink(temp.c_str());
        require(rc==0 && fsync(lock.fd)==0,"write failed or file already present");
    }
    Cert issuer() const {
        auto ca=certificate(get("ca.pem"));
        check_ca(ca.get());
        return ca;
    }
    string stage(const string &expected,const string &pem) const {
        auto r=csr(pem);
        require(peer(r.get())==expected,"unexpected peer name");
        const auto id=request_id(r.get());
        auto file=id+".csr";
        if (fs::exists(dir/file)) require(get(file)==encode(r.get()));
        else put(file,encode(r.get()));
        return id;
    }
    Request pending(const string &id) const {
        require(is_hash(id));
        auto req=csr(get(id+".csr"));
        require(id==request_id(req.get()),"CSR digest mismatch");
        return req;
    }
    string sign(const string &id) const {
        auto r=pending(id);
        require(!fs::exists(dir/(id+".pem")) && !fs::exists(dir/(id+".retired")),"request already closed");
        auto ca=issuer();
        auto k=key(get("ca.key"));
        auto x=issue(ca.get(),k.get(),X509_REQ_get0_pubkey(r.get()),peer(r.get()));
        put(id+".pem", encode(x.get()));
        return digest(x.get());
    }
    void retire(const string &id) const {
        pending(id);
        auto x=certificate(get(id+".pem"));
        put(id+".retired",digest(x.get())+"\n");
    }
    struct Row {
        string id,peer,state,leaf,expires;
    };
    std::vector<Row> list() const {
        auto ca=issuer();
        std::vector<Row> rows;
        for (auto &f:fs::directory_iterator(dir)) {
            if (f.path().extension()!=".csr") continue;
            auto id=f.path().stem().string();
            auto r=pending(id);
            Row row{id,peer(r.get()),"pending","",""};
            if (fs::exists(dir/(id+".pem"))) {
                auto x=certificate(get(id+".pem"));
                require(X509_verify(x.get(),X509_get0_pubkey(ca.get()))==1 &&
                        name(x.get())==row.peer && EVP_PKEY_eq(X509_get0_pubkey(x.get()),X509_REQ_get0_pubkey(r.get()))==1);
                row.leaf=digest(x.get());
                row.state=current(x.get())?"issued":"out-of-date";
                struct tm t{};
                char stamp[24]{};
                require(ASN1_TIME_to_tm(X509_get0_notAfter(x.get()),&t)==1 &&
                        strftime(stamp,sizeof(stamp),"%Y-%m-%dT%H:%M:%SZ",&t)==20);
                row.expires=stamp;
                if (fs::exists(dir/(id+".retired"))) {
                    require(get(id+".retired")==row.leaf+"\n");
                    row.state="retired";
                }
            }
            rows.push_back(row);
        }
        std::sort(rows.begin(),rows.end(),[](const auto &a,const auto &b){return a.id<b.id;});
        return rows;
    }
};
}
