// pki.hpp|tools/pki/nb-cert/pki.hpp|rev 1.0.0
#pragma once
// Machine-only profile adapted from wave-cert x509.c and its CSR API.
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509v3.h>
#include <array>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>

namespace nb {
using std::string;
using std::string_view;
template<auto Release> struct Free {
    template<class T> void operator()(T *p) const { Release(p); }
};
template<class T, auto Release> using Handle = std::unique_ptr<T, Free<Release>>;
using Key = Handle<EVP_PKEY, EVP_PKEY_free>;
using Cert = Handle<X509, X509_free>;
using Request = Handle<X509_REQ, X509_REQ_free>;
using Bio = Handle<BIO, BIO_free>;

inline void require(bool ok, const char *error = "certificate validation failed") {
    if (!ok) throw std::runtime_error(error);
}
inline string hex(const unsigned char *bytes, size_t n) {
    constexpr char alphabet[] = "0123456789abcdef";
    string s;
    for (size_t i=0; i<n; ++i) {
        s += alphabet[bytes[i] >> 4];
        s += alphabet[bytes[i] & 15];
    }
    return s;
}
inline bool is_hash(const string &s) {
    return s.size() == 64 && s.find_first_not_of("0123456789abcdef") == string::npos;
}
inline bool label(const string &s) {
    return !s.empty() && s.size() <= 63 && s.front() != '-' && s.back() != '-' &&
        s.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-") == string::npos;
}
inline string digest(X509 *x) {
    unsigned char h[EVP_MAX_MD_SIZE];
    unsigned n;
    require(X509_digest(x, EVP_sha256(), h, &n) == 1 && n == 32);
    return hex(h,n);
}
inline string request_id(X509_REQ *r) {
    unsigned char h[EVP_MAX_MD_SIZE];
    unsigned n;
    require(X509_REQ_digest(r, EVP_sha256(), h, &n) == 1 && n == 32);
    return hex(h,n);
}
inline Key generate() {
    Key k(EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519"));
    require(bool(k));
    return k;
}
inline int silent(char *, int, int, void *) { return 0; }
template<typename T, auto Reader>
T decode(const string &pem, string_view kind) {
    require(pem.size() <= 16384 && pem.starts_with("-----BEGIN " + string(kind) + "-----\n"), "unexpected PEM input");
    Bio b(BIO_new_mem_buf(pem.data(), int(pem.size())));
    require(bool(b));
    T obj(Reader(b.get(), nullptr, silent, nullptr));
    require(obj && !BIO_ctrl_pending(b.get()), "invalid or multiple PEM objects");
    return obj;
}
inline Cert certificate(const string &s) {
    return decode<Cert, PEM_read_bio_X509>(s,"CERTIFICATE");
}
inline Key key(const string &s) {
    Key k = decode<Key, PEM_read_bio_PrivateKey>(s, "PRIVATE KEY");
    require(EVP_PKEY_is_a(k.get(),"ED25519") == 1);
    return k;
}
template<typename T> string encode(T *obj) {
    Bio b(BIO_new(BIO_s_mem()));
    require(bool(b));
    if constexpr (std::is_same_v<T, EVP_PKEY>)
        require(PEM_write_bio_PrivateKey(b.get(), obj, nullptr, nullptr, 0, nullptr, nullptr)==1);
    else if constexpr (std::is_same_v<T, X509_REQ>)
        require(PEM_write_bio_X509_REQ(b.get(), obj)==1);
    else require(PEM_write_bio_X509(b.get(), obj)==1);
    char *p = nullptr;
    long n = BIO_get_mem_data(b.get(), &p);
    require(p && n > 0);
    return string(p, size_t(n));
}
inline void set_name(X509_NAME *dn, const string &name) {
    require(dn && label(name) && X509_NAME_add_entry_by_NID(dn, NID_commonName, MBSTRING_ASC,
            reinterpret_cast<const unsigned char *>(name.c_str()), -1, -1, 0) == 1,
            "use one lowercase DNS label as identity");
}
inline string subject(X509_NAME *dn) {
    require(dn && X509_NAME_entry_count(dn) == 1 && X509_NAME_get_index_by_NID(dn,NID_commonName,-1)==0);
    auto *value = X509_NAME_ENTRY_get_data(X509_NAME_get_entry(dn,0));
    string name(reinterpret_cast<const char *>(ASN1_STRING_get0_data(value)), size_t(ASN1_STRING_length(value)));
    require(label(name), "invalid identity");
    return name;
}
inline string peer(X509_REQ *r) { return subject(X509_REQ_get_subject_name(r)); }
inline string name(X509 *x) { return subject(X509_get_subject_name(x)); }
inline Request csr(const string &pem) {
    Request r = decode<Request, PEM_read_bio_X509_REQ>(pem,"CERTIFICATE REQUEST");
    auto *pub = X509_REQ_get0_pubkey(r.get());
    require(pub && EVP_PKEY_is_a(pub,"ED25519") == 1 && X509_REQ_get_version(r.get()) == 0 &&
            X509_REQ_get_attr_count(r.get()) == 0 && X509_REQ_verify(r.get(),pub) == 1,
            "expected a signed Ed25519 CSR without attributes");
    peer(r.get());
    return r;
}
inline Request request(EVP_PKEY *priv, const string &id) {
    Request r(X509_REQ_new());
    require(r && X509_REQ_set_version(r.get(), 0) == 1 && X509_REQ_set_pubkey(r.get(),priv) == 1);
    set_name(X509_REQ_get_subject_name(r.get()), id);
    require(X509_REQ_sign(r.get(), priv, nullptr) > 0);
    return r;
}
inline void extension(X509 *x, X509 *ca, int nid, const string &text) {
    X509V3_CTX ctx{};
    X509V3_set_ctx(&ctx, ca, x, nullptr, nullptr, 0);
    X509V3_set_ctx_nodb(&ctx);
    Handle<X509_EXTENSION, X509_EXTENSION_free> ext(X509V3_EXT_conf_nid(nullptr, &ctx, nid, text.c_str()));
    require(ext && X509_add_ext(x, ext.get(), -1) == 1, "cannot set certificate extension");
}
inline string uri(X509 *ca, const string &id) {
    return "urn:netbranch:machine:" + name(ca) + ":" + id;
}
inline bool current(X509 *x) {
    return X509_cmp_current_time(X509_get0_notBefore(x)) < 0 &&
           X509_cmp_current_time(X509_get0_notAfter(x)) > 0;
}
inline void check_ca(X509 *x) {
    auto *pub = X509_get0_pubkey(x);
    require(pub && EVP_PKEY_is_a(pub,"ED25519") && X509_check_ca(x) == 1 && X509_get_pathlen(x)==0 &&
            X509_get_key_usage(x)==KU_KEY_CERT_SIGN && current(x) &&
            X509_NAME_cmp(X509_get_issuer_name(x),X509_get_subject_name(x))==0 && X509_verify(x,pub)==1,
            "invalid or expired site issuer");
    name(x);
}
inline void check_leaf(X509 *ca, X509 *x, const string &id, EVP_PKEY *pub) {
    Handle<X509_STORE, X509_STORE_free> store(X509_STORE_new());
    Handle<X509_STORE_CTX, X509_STORE_CTX_free> ctx(X509_STORE_CTX_new());
    require(store && ctx && X509_STORE_add_cert(store.get(),ca) == 1 &&
            X509_STORE_CTX_init(ctx.get(),store.get(),x,nullptr)==1 &&
            X509_STORE_CTX_set_purpose(ctx.get(), X509_PURPOSE_SSL_CLIENT)==1 &&
            X509_verify_cert(ctx.get()) == 1 && X509_check_ca(x)==0 &&
            X509_get_key_usage(x)==KU_DIGITAL_SIGNATURE && X509_get_extended_key_usage(x)==XKU_SSL_CLIENT &&
            name(x)==id && pub && EVP_PKEY_is_a(pub,"ED25519") && EVP_PKEY_eq(X509_get0_pubkey(x),pub)==1,
            "incorrect issuer, leaf purpose, peer, validity or key");
    Handle<GENERAL_NAMES, GENERAL_NAMES_free> san(static_cast<GENERAL_NAMES*>(
            X509_get_ext_d2i(x, NID_subject_alt_name, nullptr, nullptr)));
    require(san && sk_GENERAL_NAME_num(san.get())==1);
    auto *entry = sk_GENERAL_NAME_value(san.get(),0);
    require(entry && entry->type==GEN_URI);
    auto *v = entry->d.uniformResourceIdentifier;
    require(string_view(reinterpret_cast<const char*>(ASN1_STRING_get0_data(v)),
            size_t(ASN1_STRING_length(v))) == uri(ca,id), "incorrect peer URI");
}
inline Cert issue(X509 *ca, EVP_PKEY *priv, EVP_PKEY *pub, const string &id) {
    Cert x(X509_new());
    Handle<BIGNUM, BN_free> serial(BN_new());
    require(x && serial && BN_rand(serial.get(), 159, BN_RAND_TOP_ONE, BN_RAND_BOTTOM_ANY)==1 &&
            BN_to_ASN1_INTEGER(serial.get(), X509_get_serialNumber(x.get())) &&
            X509_set_version(x.get(),2)==1 && X509_set_pubkey(x.get(),pub)==1);
    set_name(X509_get_subject_name(x.get()), id);
    X509 *issuer = ca ? ca : x.get();
    require(X509_set_issuer_name(x.get(),X509_get_subject_name(issuer))==1 &&
            X509_gmtime_adj(X509_getm_notBefore(x.get()),-60) &&
            X509_gmtime_adj(X509_getm_notAfter(x.get()), (ca?90L:3650L)*86400));
    if (ca) {
        require(X509_check_private_key(ca,priv)==1 &&
                ASN1_TIME_compare(X509_get0_notAfter(x.get()),X509_get0_notAfter(ca))==-1,
                "issuer key mismatch or insufficient remaining validity");
    }
    extension(x.get(),issuer,NID_basic_constraints,ca?"critical,CA:FALSE":"critical,CA:TRUE,pathlen:0");
    extension(x.get(),issuer,NID_key_usage,ca?"critical,digitalSignature":"critical,keyCertSign");
    extension(x.get(),issuer,NID_subject_key_identifier,"hash");
    extension(x.get(),issuer,NID_authority_key_identifier,"keyid:always");
    if (ca) {
        extension(x.get(),ca,NID_ext_key_usage,"clientAuth");
        extension(x.get(),ca,NID_subject_alt_name,"URI:"+uri(ca,id));
    }
    require(X509_sign(x.get(),priv,nullptr)>0);
    if (ca) check_leaf(ca,x.get(),id,pub);
    else check_ca(x.get());
    return x;
}
}
