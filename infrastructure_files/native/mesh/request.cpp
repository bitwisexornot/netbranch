// request.cpp|infrastructure_files/native/mesh/request.cpp|rev 5.0.0
// Endpoint-only subset of nb-cert. No CA initialization or issuance command.
#include "../../../nb-cert/vault.hpp"
#include <iostream>

namespace {
using namespace nb;

void request_at(const fs::path& destination, const string& name) {
    require(destination.is_absolute() && label(name), "expected absolute path and DNS label");
    Vault d(destination,true);
    auto k=generate();
    auto r=request(k.get(),name);
    d.put("machine.key",encode(k.get()));
    d.put("request.pem",encode(r.get()));
    std::cout<<request_id(r.get())<<'\n';
}

void install_at(const fs::path& destination,const fs::path& anchor,
                const string& expected,const fs::path& leaf) {
    require(destination.is_absolute() && anchor.is_absolute() && leaf.is_absolute() && is_hash(expected));
    Vault d(destination);
    auto r=csr(d.get("request.pem"));
    auto k=key(d.get("machine.key"));
    auto ca=certificate(read_file(anchor,false));
    require(digest(ca.get())==expected,"unapproved certificate authority");
    check_ca(ca.get());
    require(EVP_PKEY_eq(X509_REQ_get0_pubkey(r.get()),k.get())==1);
    auto x=certificate(read_file(leaf,false));
    check_leaf(ca.get(),x.get(),peer(r.get()),k.get());
    // A repeated install verifies both staged files. Never replace another key.
    auto stage=[&](const string& file,const string& value) {
        if (fs::exists(d.dir/file)) require(d.get(file)==value,"stored certificate differs");
        else d.put(file,value);
    };
    stage("ca.pem",encode(ca.get()));
    stage("machine.pem",encode(x.get()));
    std::cout<<digest(x.get())<<'\n';
}
}

int main(int argc,char** argv) try {
    umask(0077);
    const std::string op=argc>1?argv[1]:"";
    if (argc==2 && op=="version") std::cout<<"netbranch-request 5.0.0\n";
    else if (argc==4 && op=="request") request_at(argv[2],argv[3]);
    else if (argc==6 && op=="install") install_at(argv[2],argv[3],argv[4],argv[5]);
    else {
        std::cerr<<"netbranch-request request NEW_DEVICE PEER | install DEVICE CA_PEM CA_SHA256 LEAF_PEM | version\n";
        return 2;
    }
    return 0;
} catch (const std::exception& e) {
    std::cerr<<"netbranch-request: "<<e.what()<<'\n';
    return 1;
}
