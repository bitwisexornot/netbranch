// portal.cpp|tools/pki/nb-cert/portal.cpp|rev 1.0.0
// Certificate pane adapted from WAVEAdmin CertificatePane and CertificateStatusHtml.
// The dedicated CGI server terminates mTLS. It must export the original peer PEM.
#include "vault.hpp"
#include <openssl/hmac.h>
#include <iostream>
#include <cstdlib>

namespace {
using namespace nb;
string field(const char *name) {
    auto *value=std::getenv(name);
    require(value && *value, "missing CGI field");
    return value;
}
string token(const string &key, const string &input) {
    unsigned char h[EVP_MAX_MD_SIZE];
    unsigned n;
    require(is_hash(key) && HMAC(EVP_sha256(), key.data(), int(key.size()),
            reinterpret_cast<const unsigned char*>(input.data()), input.size(), h, &n) && n==32);
    return hex(h,n);
}
void response(const char *status, const string &html) {
    std::cout<<"Status: "<<status<<"\r\nContent-Type: text/html; charset=utf-8\r\n"
             <<"Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
             <<"Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; "
               "base-uri 'none'; form-action 'self'\r\nReferrer-Policy: no-referrer\r\n\r\n"
             <<html;
}
const char *top=R"html(<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>NetBranch | Machine certificates</title>
<style>
body{font:16px/1.5 system-ui;margin:auto;max-width:66rem;background:#eff3f7;color:#122e40;padding:2rem}
header,article{background:white;border-radius:.5rem;margin:1rem 0;padding:1.25rem}
h1,h2,p{margin:.25rem 0 .6rem}code,pre{overflow-wrap:anywhere;white-space:pre-wrap}
header{border-top:4px solid #116660}button,summary{font:inherit;cursor:pointer}
button{margin-top:.8rem;padding:.5rem .8rem;color:white;background:#155d5b;border:0;border-radius:.3rem}
summary{color:#12497a}strong{color:#155d5b}
</style><header><strong>NETBRANCH / ISSUER</strong><h1>Machine certificates</h1>
<p>Verify the peer and request fingerprint independently before signing. A certificate alone grants no network access.</p>
)html";
}
int main(int argc, char **) try {
    using namespace nb;
    umask(0077);
    require(argc==1 && field("HTTPS")=="on" && field("SSL_CLIENT_VERIFY")=="SUCCESS" &&
            field("SCRIPT_NAME")=="/nb-cert-portal");
    // These are per-request CGI metadata. All trust settings come from protected files.
    Vault d("/var/lib/netbranch/nb-cert-portal");
    auto ca=d.issuer();
    auto op=certificate(field("SSL_CLIENT_CERT"));
    const string actor=digest(op.get()),host=field("HTTP_HOST");
    require(current(op.get()) && X509_check_ca(op.get())==0 &&
            X509_check_purpose(op.get(),X509_PURPOSE_SSL_CLIENT,0)==1 &&
            X509_verify(op.get(),X509_get0_pubkey(ca.get()))!=1 &&
            d.get("operator.sha256")==actor+"\n" && d.get("portal.host")==host+"\n");
    const string context="https://"+host+"\n"+actor+"\n"+digest(ca.get())+"\n";
    const string secret=d.get("form.key");
    require(is_hash(secret));
    auto method=field("REQUEST_METHOD");
    if (method=="POST") {
        require(field("HTTP_ORIGIN")=="https://"+host &&
                field("CONTENT_TYPE")=="application/x-www-form-urlencoded");
        const string length=field("CONTENT_LENGTH");
        require(length=="142" || length=="144");
        string body(size_t(std::stoi(length)), '\0');
        require(bool(std::cin.read(body.data(),std::streamsize(body.size()))));
        // The only accepted form is sign=HASH&confirm=HMAC or retire=HASH&confirm=HMAC.
        const bool sign=body.starts_with("sign=");
        require(sign || body.starts_with("retire="));
        auto id=body.substr(sign?5:7,64);
        string action=(sign?"sign=":"retire=")+id;
        const string expected=action+"&confirm="+token(secret,context+action);
        require(is_hash(id) && expected.size()==body.size() &&
                CRYPTO_memcmp(expected.data(),body.data(),body.size())==0);
        if (sign) d.sign(id);
        else d.retire(id);
        std::cerr<<"nb-cert-portal actor="<<actor<<" request="<<id
                 <<" action="<<(sign?"issue":"retire")<<" result=committed\n";
        std::cout<<"Status: 303 See Other\r\nLocation: /nb-cert-portal\r\nCache-Control: no-store\r\n\r\n";
        return 0;
    }
    require(method=="GET");
    string page=top;
    page+="Site <strong>"+name(ca.get())+"</strong><br>CA SHA-256 <code>"+digest(ca.get())+"</code>";
    page+="<details><summary>Public CA certificate</summary><pre>"+encode(ca.get())+"</pre></details></header>";
    auto rows=d.list();
    if (rows.empty()) page+="<p>No requests yet. Stage a peer CSR with nb-cert stage.</p>";
    for (const auto &row:rows) {
        page+="<article><h2>"+row.peer+" · "+row.state+"</h2><p>Request SHA-256 <code>"+row.id+"</code></p>";
        if (!row.leaf.empty()) {
            page+="<p>Leaf SHA-256 <code>"+row.leaf+"</code><br>Expires "+row.expires+"</p>";
            page+="<details><summary>Public leaf PEM</summary><pre>"+
                    encode(certificate(d.get(row.id+".pem")).get())+"</pre></details>";
        }
        if (row.state!="retired") {
            bool sign=row.state=="pending";
            const string action=sign?"sign":"retire";
            if (!sign) page+="<p>Withdraw the grant in Management first. Retirement here updates only this inventory.</p>";
            page+="<form method=post action=/nb-cert-portal><input type=hidden name="+action+" value="+row.id+
                  "><input type=hidden name=confirm value="+token(secret,context+action+"="+row.id)+
                  "><button>"+(sign?"Sign verified request":"Record retirement")+"</button></form>";
        }
        page+="</article>";
    }
    response("200 OK",page+"</html>");
    return 0;
} catch (const std::exception &) {
    response("403 Forbidden","Certificate operation refused. Check the protected issuer, operator and request.");
    return 0;
}
