/*
 * Builds one certificate request from a tq5 case file with TrustedQSL's
 * tqsl_createCertRequest. The case format is in README.md.
 *
 * usage: generate CASEFILE OUTFILE
 *
 * Signed kinds (renewal, additional) import signer.p12 from the working
 * directory and sign with it.
 */
#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "tqsllib.h"

static const char *case_path;

static void die(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "%s: ", case_path);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
    exit(1);
}

static void check(int result, const char *what) {
    if (result) {
        int err = tQSL_Error;
        die("%s (rc=%d, tQSL_Error=%d): %s", what, result, err, tqsl_getErrorString());
    }
}

static const char *keys[] = {
    "kind", "callsign", "name", "email", "address1", "address2", "city", "state",
    "postal", "country", "dxcc", "notbefore", "notafter", NULL,
};

static void copy(char *dst, size_t size, const char *src, const char *key) {
    if (strlen(src) >= size)
        die("%s is longer than %d bytes", key, (int)size - 1);
    strcpy(dst, src);
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s CASEFILE OUTFILE\n", argv[0]);
        return 2;
    }
    case_path = argv[1];
    char *values[sizeof keys / sizeof keys[0]] = {0};

    FILE *f = fopen(case_path, "rb");
    if (!f)
        die("open failed");
    char line[4096];
    while (fgets(line, sizeof line, f)) {
        size_t n = strlen(line);
        if (n == sizeof line - 1 && line[n - 1] != '\n')
            die("line too long");
        while (n > 0 && isspace((unsigned char)line[n - 1]))
            line[--n] = 0;
        char *p = line;
        while (*p == ' ' || *p == '\t')
            p++;
        if (!*p || *p == '#')
            continue;
        char *key = p;
        while (*p && *p != ' ' && *p != '\t')
            p++;
        if (*p)
            *p++ = 0;
        while (*p == ' ' || *p == '\t')
            p++;
        int i;
        for (i = 0; keys[i]; i++)
            if (!strcmp(keys[i], key))
                break;
        if (!keys[i])
            die("unknown key %s", key);
        if (values[i])
            die("key %s repeated", key);
        values[i] = strdup(p);
    }
    fclose(f);
    for (int i = 0; keys[i]; i++)
        if (!values[i])
            die("missing key %s", keys[i]);
    const char *kind = values[0];
    int signed_kind = !strcmp(kind, "renewal") || !strcmp(kind, "additional");
    if (!signed_kind && strcmp(kind, "new"))
        die("kind must be new, renewal or additional");

    check(tqsl_init(), "init");
    TQSL_CERT_REQ req;
    memset(&req, 0, sizeof req);
    copy(req.providerName, sizeof req.providerName, "American Radio Relay League", "provider");
    copy(req.providerUnit, sizeof req.providerUnit, "Logbook of the World", "provider unit");
    copy(req.callSign, sizeof req.callSign, values[1], "callsign");
    copy(req.name, sizeof req.name, values[2], "name");
    copy(req.emailAddress, sizeof req.emailAddress, values[3], "email");
    copy(req.address1, sizeof req.address1, values[4], "address1");
    copy(req.address2, sizeof req.address2, values[5], "address2");
    copy(req.city, sizeof req.city, values[6], "city");
    copy(req.state, sizeof req.state, values[7], "state");
    copy(req.postalCode, sizeof req.postalCode, values[8], "postal");
    copy(req.country, sizeof req.country, values[9], "country");
    char *end;
    req.dxccEntity = (int)strtol(values[10], &end, 10);
    if (!values[10][0] || *end)
        die("dxcc %s is not a number", values[10]);
    check(tqsl_initDate(&req.qsoNotBefore, values[11]), "notbefore");
    if (strcmp(values[12], "-"))
        check(tqsl_initDate(&req.qsoNotAfter, values[12]), "notafter");

    if (signed_kind) {
        check(tqsl_importPKCS12File("signer.p12", "", "", NULL, NULL, NULL), "import signer");
        tQSL_Cert *list = NULL;
        int count = 0;
        /* The store holds only the signer, whatever the request's callsign. */
        check(tqsl_selectCertificates(&list, &count, NULL, 0, NULL, NULL, 1), "select signer");
        if (count != 1)
            die("want one signing certificate, found %d", count);
        char password[] = "";
        check(tqsl_beginSigning(list[0], password, NULL, NULL), "begin signing");
        req.signer = list[0];
        req.renew = !strcmp(kind, "renewal");
    }
    check(tqsl_createCertRequest(argv[2], &req, NULL, NULL), "tqsl_createCertRequest");
    return 0;
}
