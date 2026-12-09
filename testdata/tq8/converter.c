/*
 * Runs one tq8 case file through TrustedQSL's ADIF converter and records
 * everything the library returns. The case format is in README.md.
 *
 * usage: converter CASEFILE OUTDIR NAME
 *
 * Certificates are read from cert1.p12, cert2.p12, ... in the working
 * directory, one per cert line. Run N writes OUTDIR/NAME.N.gabbi, .events
 * and .db.
 */
#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "tqsllib.h"
#include "tqslerrno.h"
#include "tqslconvert.h"

#define MAXLINE 8192
#define MAXITEMS 256

struct pair {
    char *a;
    char *b;
};

struct run {
    char *adif;
    int allowdupes;
    int commit;
};

static const char *case_path;
static int case_line;

static void die(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    if (case_line > 0)
        fprintf(stderr, "%s:%d: ", case_path, case_line);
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

static char *dup(const char *s) {
    char *p = strdup(s);
    if (!p)
        die("out of memory");
    return p;
}

/* Splits off the next whitespace-delimited token and returns it, or NULL. */
static char *token(char **s) {
    char *p = *s;
    while (*p == ' ' || *p == '\t')
        p++;
    if (!*p) {
        *s = p;
        return NULL;
    }
    char *start = p;
    while (*p && *p != ' ' && *p != '\t')
        p++;
    if (*p)
        *p++ = 0;
    *s = p;
    return start;
}

static char *rest(char *s) {
    while (*s == ' ' || *s == '\t')
        s++;
    return s;
}

static int parse_flag(const char *tok, const char *name) {
    size_t n = strlen(name);
    if (strncmp(tok, name, n) || tok[n] != '=' || (tok[n + 1] != '0' && tok[n + 1] != '1') || tok[n + 2])
        die("want %s=0 or %s=1, got %s", name, name, tok);
    return tok[n + 1] == '1';
}

/* Event and database fields escape backslash, newline, CR and tab. */
static void put_escaped(FILE *f, const char *s) {
    for (; *s; s++) {
        switch (*s) {
        case '\\': fputs("\\\\", f); break;
        case '\n': fputs("\\n", f); break;
        case '\r': fputs("\\r", f); break;
        case '\t': fputs("\\t", f); break;
        default: fputc(*s, f);
        }
    }
}

static FILE *open_out(const char *dir, const char *name, int n, const char *ext) {
    char path[4096];
    if (snprintf(path, sizeof path, "%s/%s.%d.%s", dir, name, n, ext) >= (int)sizeof path)
        die("output path too long");
    FILE *f = fopen(path, "wb");
    if (!f)
        die("open %s failed", path);
    return f;
}

static void close_out(FILE *f) {
    if (ferror(f) || fclose(f))
        die("write failed");
}

/* GRIDSQUARE as the station editor sets it (tqslwiz.cpp:1038-1141). */
static char *edit_grids(const char *value) {
    int ntok = 1;
    for (const char *p = value; *p; p++)
        if (*p == ',')
            ntok++;
    size_t cap = strlen(value) * 2 + 64;
    char *out = (char *)calloc(1, cap);
    char *work = dup(value);
    if (!out)
        die("out of memory");
    char *p = work;
    for (int i = 0; i < ntok; i++) {
        char *comma = strchr(p, ',');
        if (comma)
            *comma = 0;
        while (isspace((unsigned char)*p))
            p++;
        size_t n = strlen(p);
        while (n > 0 && isspace((unsigned char)p[n - 1]))
            p[--n] = 0;
        char grid[TQSL_GRID_MAX + 1];
        int rc = tqsl_verifyGridFormat(p, ntok == 1, grid, sizeof grid);
        if (rc)
            die("GRIDSQUARE token \"%s\" fails tqsl_verifyGridFormat (%d)", p, rc);
        if (i > 0)
            strcat(out, ",");
        strcat(out, grid);
        p = comma ? comma + 1 : p + n;
    }
    free(work);
    return out;
}

static int cmp_pair(const void *x, const void *y) {
    return strcmp(((const struct pair *)x)->a, ((const struct pair *)y)->a);
}

static void dump_db(FILE *f) {
    tQSL_Converter conv = NULL;
    check(tqsl_beginConverter(&conv), "dump: begin converter");
    static struct pair rows[65536];
    int n = 0;
    for (;;) {
        char key[4096], data[4096];
        memset(key, 0, sizeof key);
        memset(data, 0, sizeof data);
        int rc = tqsl_getDuplicateRecordsV2(conv, key, data, sizeof key - 1);
        if (rc == -1)
            break;
        if (rc != 0)
            check(rc, "dump: tqsl_getDuplicateRecordsV2");
        if (n == (int)(sizeof rows / sizeof rows[0]))
            die("dump: too many rows");
        rows[n].a = dup(key);
        rows[n].b = dup(data);
        n++;
    }
    check(tqsl_endConverter(&conv), "dump: end converter");
    qsort(rows, n, sizeof rows[0], cmp_pair);
    for (int i = 0; i < n; i++) {
        put_escaped(f, rows[i].a);
        fputc('\t', f);
        put_escaped(f, rows[i].b);
        fputc('\n', f);
        free(rows[i].a);
        free(rows[i].b);
    }
}

/* Returns the record type: IDENT, or the value of Rec_Type. */
static const char *record_type(const char *rec, char *buf, size_t bufsiz) {
    if (!strncmp(rec, "<TQSL_IDENT:", 12))
        return "IDENT";
    const char *p = strstr(rec, "<Rec_Type:");
    if (!p)
        die("record without Rec_Type: %.60s", rec);
    p += 10;
    int len = atoi(p);
    const char *v = strchr(p, '>');
    if (!v || len <= 0 || (size_t)len >= bufsiz || strlen(v + 1) < (size_t)len)
        die("malformed Rec_Type: %.60s", rec);
    memcpy(buf, v + 1, len);
    buf[len] = 0;
    return buf;
}

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "usage: %s CASEFILE OUTDIR NAME\n", argv[0]);
        return 2;
    }
    case_path = argv[1];
    const char *outdir = argv[2];
    const char *name = argv[3];

    static struct pair station[MAXITEMS], modemaps[MAXITEMS], seeds[MAXITEMS];
    static struct run runs[MAXITEMS];
    static char *cert_call[MAXITEMS];
    static int cert_dxcc[MAXITEMS];
    int nstation = 0, nmodemaps = 0, nseeds = 0, nruns = 0, ncerts = 0;
    int have_filter = 0;
    char *filter_from = NULL, *filter_to = NULL;

    check(tqsl_init(), "init");

    FILE *cf = fopen(case_path, "rb");
    if (!cf)
        die("open %s failed", case_path);
    char line[MAXLINE];
    while (fgets(line, sizeof line, cf)) {
        case_line++;
        size_t n = strlen(line);
        if (n == sizeof line - 1 && line[n - 1] != '\n')
            die("line too long");
        while (n > 0 && isspace((unsigned char)line[n - 1]))
            line[--n] = 0;
        char *p = line;
        char *kw = token(&p);
        if (!kw || kw[0] == '#')
            continue;
        if (nstation == MAXITEMS || nmodemaps == MAXITEMS || nseeds == MAXITEMS || nruns == MAXITEMS)
            die("too many directives");
        if (!strcmp(kw, "cert")) {
            char *tok[5];
            int k = 0;
            for (char *t; (t = token(&p)) != NULL; k++)
                if (k < 5)
                    tok[k] = t;
            if (k != 5)
                die("cert wants CALL DXCC NOTBEFORE NOTAFTER SERIAL");
            char *end;
            long dx = strtol(tok[1], &end, 10);
            if (!tok[1][0] || *end || dx < 0)
                die("cert DXCC %s is not a number", tok[1]);
            long long serial = strtoll(tok[4], &end, 10);
            if (!tok[4][0] || *end || serial <= 0)
                die("cert SERIAL %s is not a positive number", tok[4]);
            if (ncerts == MAXITEMS)
                die("too many directives");
            cert_call[ncerts] = dup(tok[0]);
            cert_dxcc[ncerts] = (int)dx;
            ncerts++;
        } else if (!strcmp(kw, "station")) {
            char *field = token(&p);
            char *value = rest(p);
            if (!field || !*value)
                die("station wants FIELD VALUE");
            for (int i = 0; i < nstation; i++)
                if (!strcmp(station[i].a, field))
                    die("station field %s repeated", field);
            station[nstation].a = dup(field);
            station[nstation].b = dup(value);
            nstation++;
        } else if (!strcmp(kw, "modemap")) {
            char *from = token(&p), *to = token(&p);
            if (!from || !to || token(&p))
                die("modemap wants ADIFMODE GABBIMODE");
            modemaps[nmodemaps].a = dup(from);
            modemaps[nmodemaps].b = dup(to);
            nmodemaps++;
        } else if (!strcmp(kw, "filter")) {
            char *from = token(&p), *to = token(&p);
            if (!from || !to || token(&p))
                die("filter wants FROM TO");
            if (have_filter)
                die("filter repeated");
            have_filter = 1;
            filter_from = dup(from);
            filter_to = dup(to);
        } else if (!strcmp(kw, "seed")) {
            char *kv = rest(p);
            char *tab = strchr(kv, '\t');
            if (!tab || tab == kv)
                die("seed wants KEY<TAB>VALUE");
            *tab = 0;
            seeds[nseeds].a = dup(kv);
            seeds[nseeds].b = dup(tab + 1);
            nseeds++;
        } else if (!strcmp(kw, "run")) {
            char *adif = token(&p), *ad = token(&p), *cm = token(&p);
            if (!adif || !ad || !cm || token(&p))
                die("run wants ADIFFILE allowdupes=0|1 commit=0|1");
            runs[nruns].adif = dup(adif);
            runs[nruns].allowdupes = parse_flag(ad, "allowdupes");
            runs[nruns].commit = parse_flag(cm, "commit");
            nruns++;
        } else {
            die("unknown directive %s", kw);
        }
    }
    if (ferror(cf))
        die("read failed");
    fclose(cf);
    case_line = 0;
    if (ncerts == 0 || nruns == 0)
        die("a case needs at least one cert and one run");

    const char *call = NULL;
    int dxcc = -1;
    for (int i = 0; i < nstation; i++) {
        if (!strcmp(station[i].a, "CALL"))
            call = station[i].b;
        if (!strcmp(station[i].a, "DXCC")) {
            char *end;
            dxcc = (int)strtol(station[i].b, &end, 10);
            if (*end || dxcc < 0)
                die("station DXCC %s is not a number", station[i].b);
        }
    }
    if (!call || dxcc < 0)
        die("a case needs station CALL and station DXCC");

    tQSL_Date from, to;
    tQSL_Date *fromp = NULL, *top = NULL;
    if (have_filter) {
        if (strcmp(filter_from, "-")) {
            check(tqsl_initDate(&from, filter_from), "filter FROM");
            fromp = &from;
        }
        if (strcmp(filter_to, "-")) {
            check(tqsl_initDate(&to, filter_to), "filter TO");
            top = &to;
        }
    }

    for (int i = 1; i <= ncerts; i++) {
        char p12[64];
        snprintf(p12, sizeof p12, "cert%d.p12", i);
        check(tqsl_importPKCS12File(p12, "", "", NULL, NULL, NULL), p12);
    }
    for (int i = 0; i < nmodemaps; i++)
        check(tqsl_setADIFMode(modemaps[i].a, modemaps[i].b), "tqsl_setADIFMode");

    /* Station: call and entity first, then each page's fields in page order. */
    tQSL_Location loc = NULL;
    check(tqsl_initStationLocationCapture(&loc), "location");
    check(tqsl_setStationLocationCapturePage(loc, 1), "page 1");
    check(tqsl_setLocationCallSign(loc, call, dxcc), "station CALL/DXCC");
    check(tqsl_updateStationLocationCapture(loc), "update page 1");
    static int used[MAXITEMS];
    for (int i = 0; i < nstation; i++)
        used[i] = !strcmp(station[i].a, "CALL") || !strcmp(station[i].a, "DXCC");
    for (;;) {
        int numf = 0;
        check(tqsl_getNumLocationField(loc, &numf), "field count");
        for (int f = 0; f < numf; f++) {
            char gabbi[256];
            check(tqsl_getLocationFieldDataGABBI(loc, f, gabbi, sizeof gabbi), "field name");
            for (int i = 0; i < nstation; i++) {
                if (used[i] || strcmp(station[i].a, gabbi))
                    continue;
                used[i] = 1;
                char *value = !strcmp(gabbi, "GRIDSQUARE") ? edit_grids(station[i].b) : dup(station[i].b);
                int rc = tqsl_setLocationField(loc, gabbi, value);
                if (rc)
                    die("tqsl_setLocationField(%s, \"%s\") returned %d", gabbi, value, rc);
                check(tqsl_updateStationLocationCapture(loc), gabbi);
                free(value);
            }
        }
        /* It returns 1 with no error on the last page, as location.cpp:4189 expects. */
        int more = 0;
        if (tqsl_hasNextStationLocationCapture(loc, &more) || !more)
            break;
        check(tqsl_nextStationLocationCapture(loc), "next page");
    }
    for (int i = 0; i < nstation; i++)
        if (!used[i])
            die("station field %s is on no location page for DXCC %d", station[i].a, dxcc);

    /*
     * Flags 1 is TQSL_SELECT_CERT_WITHKEYS alone, so tqsl_filter_cert_list
     * (openssl_cert.cpp:3810-3923) drops expired and superseded certificates
     * and those whose callsign or DXCC differs from the station's. The
     * harness's certificates are valid for 3650 days and carry no
     * supercededCertificate extension, so only a callsign or DXCC mismatch
     * can drop one.
     */
    int want = 0;
    for (int i = 0; i < ncerts; i++)
        if (!strcmp(cert_call[i], call) && (dxcc == 0 || cert_dxcc[i] == dxcc))
            want++;
    tQSL_Cert *certs = NULL;
    int count = 0;
    check(tqsl_selectCertificates(&certs, &count, call, dxcc, NULL, NULL, 1), "select certificates");
    if (count != want || count < 1)
        die("tqsl_selectCertificates returned %d certificates; the case declares %d, %d of them for %s in DXCC %d",
            count, ncerts, want, call, dxcc);

    /* TQSL probes the duplicate database at startup (tqsl.cpp:6390-6397). */
    tQSL_Converter probe = NULL;
    check(tqsl_beginConverter(&probe), "probe: begin converter");
    tqsl_putDuplicateRecord(probe, NULL, NULL, 0);
    tqsl_endConverter(&probe);
    tqsl_getErrorString();

    if (nseeds > 0) {
        tQSL_Converter seeder = NULL;
        check(tqsl_beginConverter(&seeder), "seed: begin converter");
        for (int i = 0; i < nseeds; i++)
            check(tqsl_putDuplicateRecord(seeder, seeds[i].a, seeds[i].b, (int)strlen(seeds[i].a)), "seed");
        check(tqsl_converterCommit(seeder), "seed: commit");
        check(tqsl_endConverter(&seeder), "seed: end converter");
    }

    char dir[4096];
    snprintf(dir, sizeof dir, "%s", case_path);
    char *slash = strrchr(dir, '/');
    if (slash)
        slash[1] = 0;
    else
        strcpy(dir, "./");

    for (int r = 0; r < nruns; r++) {
        char adif[8192];
        if (snprintf(adif, sizeof adif, "%s%s", dir, runs[r].adif) >= (int)sizeof adif)
            die("ADIF path too long");
        tQSL_Converter conv = NULL;
        check(tqsl_beginADIFConverter(&conv, adif, certs, count, loc), adif);
        check(tqsl_setADIFConverterDateFilter(conv, fromp, top), "date filter");
        check(tqsl_setConverterAllowDuplicates(conv, runs[r].allowdupes), "allow duplicates");
        check(tqsl_setConverterAppName(conv, "go-gabbi-fixture"), "app name");

        FILE *gabbi = open_out(outdir, name, r + 1, "gabbi");
        FILE *events = open_out(outdir, name, r + 1, "events");
        for (int iter = 0;; iter++) {
            if (iter > 100000)
                die("run %d: converter did not finish", r + 1);
            const char *rec = tqsl_getConverterGABBI(conv);
            if (rec) {
                char type[64];
                fputs(rec, gabbi);
                fprintf(events, "REC %s\n", record_type(rec, type, sizeof type));
                continue;
            }
            int err = tQSL_Error;
            if (err == TQSL_NO_ERROR)
                break;
            char custom[sizeof tQSL_CustomError];
            memcpy(custom, tQSL_CustomError, sizeof custom);
            custom[sizeof custom - 1] = 0;
            const char *msg = tqsl_getErrorString();
            fprintf(events, "ERR %d\t", err);
            put_escaped(events, msg);
            fputc('\t', events);
            put_escaped(events, custom);
            fputc('\n', events);
            if (err == TQSL_SIGNINIT_ERROR) {
                tQSL_Cert cert;
                check(tqsl_getConverterCert(conv, &cert), "converter cert");
                char password[] = "";
                check(tqsl_beginSigning(cert, password, NULL, NULL), "begin signing");
            }
        }
        close_out(gabbi);
        close_out(events);
        if (runs[r].commit)
            check(tqsl_converterCommit(conv), "commit");
        else
            check(tqsl_converterRollBack(conv), "rollback");
        check(tqsl_endConverter(&conv), "end converter");

        FILE *db = open_out(outdir, name, r + 1, "db");
        dump_db(db);
        close_out(db);
    }
    return 0;
}
