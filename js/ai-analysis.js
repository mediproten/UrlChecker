/* AI-assisted implementation of a structured URL risk analyzer. It provides explainable heuristic analysis and does not guarantee error-free or complete threat detection. */


(() => {
    "use strict";

    const VERSION = "2.0.0";
    const MAX_URL_LENGTH = 8192;
    const MAX_QUERY_ITEMS = 80;
    const MAX_PATH_SEGMENTS = 40;

    const SHORTENERS = new Set([
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
        "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy", "short.io",
        "lnkd.in", "s.id", "trib.al", "soo.gd", "v.gd", "qr.ae", "adf.ly"
    ]);

    const HIGH_RISK_TLDS = new Set([
        "zip", "mov", "country", "gq", "tk", "ml", "cf", "ga", "work", "click",
        "rest", "fit", "party", "review", "country", "stream", "download"
    ]);

    const MULTI_PART_SUFFIXES = new Set([
        "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
        "co.nz", "net.nz", "org.nz", "co.jp", "ne.jp", "com.br", "com.mx",
        "com.tr", "com.cn", "com.sg", "com.my", "co.in", "firm.in", "net.in",
        "org.in", "co.za", "com.ar", "com.tw", "com.hk", "com.ua", "com.pl"
    ]);

    const SUSPICIOUS_WORDS = new Set([
        "account", "accounts", "accountverify", "auth", "authentication", "billing",
        "confirm", "confirmation", "credential", "credentials", "customer", "debug",
        "gift", "invoice", "login", "log-in", "mfa", "otp", "password", "pay",
        "payment", "recovery", "reset", "secure", "security", "signin", "sign-in",
        "support", "unlock", "update", "validate", "verification", "verify", "wallet",
        "webscr", "checkout", "session", "token", "claim", "bonus", "prize"
    ]);

    const REDIRECT_KEYS = new Set([
        "url", "uri", "target", "dest", "destination", "redirect", "redirect_url",
        "redirect_uri", "return", "returnto", "return_to", "next", "continue",
        "forward", "callback", "goto", "out", "link", "to"
    ]);

    const DANGEROUS_EXTENSIONS = new Set([
        "exe", "msi", "bat", "cmd", "com", "scr", "pif", "hta", "jar", "js",
        "jse", "vbs", "vbe", "ps1", "psm1", "sh", "app", "dmg", "pkg", "iso",
        "img", "apk", "deb", "rpm", "dll", "sys", "reg", "lnk"
    ]);

    const ARCHIVE_EXTENSIONS = new Set([
        "zip", "rar", "7z", "tar", "gz", "bz2", "xz", "cab", "ace", "arj"
    ]);

    const BRANDS = [
        { name: "Google", domains: ["google.com", "google.co.uk", "google.de", "google.ca", "google.com.au"] },
        { name: "Microsoft", domains: ["microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com"] },
        { name: "Apple", domains: ["apple.com", "icloud.com"] },
        { name: "Amazon", domains: ["amazon.com", "amazon.co.uk", "amazon.de", "amazon.ca", "amazon.co.jp"] },
        { name: "PayPal", domains: ["paypal.com", "paypal.me"] },
        { name: "Facebook", domains: ["facebook.com", "fb.com", "messenger.com"] },
        { name: "Instagram", domains: ["instagram.com"] },
        { name: "WhatsApp", domains: ["whatsapp.com", "whatsapp.net"] },
        { name: "Netflix", domains: ["netflix.com"] },
        { name: "YouTube", domains: ["youtube.com", "youtu.be"] },
        { name: "TikTok", domains: ["tiktok.com"] },
        { name: "X", domains: ["x.com", "twitter.com"] },
        { name: "LinkedIn", domains: ["linkedin.com", "lnkd.in"] },
        { name: "GitHub", domains: ["github.com", "github.io"] },
        { name: "Discord", domains: ["discord.com", "discord.gg"] },
        { name: "Steam", domains: ["steampowered.com", "steamcommunity.com"] },
        { name: "Binance", domains: ["binance.com"] },
        { name: "Coinbase", domains: ["coinbase.com"] },
        { name: "Telegram", domains: ["telegram.org", "t.me"] },
        { name: "Dropbox", domains: ["dropbox.com"] },
        { name: "Adobe", domains: ["adobe.com"] },
        { name: "Yahoo", domains: ["yahoo.com", "yahoo.co.jp"] },
        { name: "DHL", domains: ["dhl.com"] },
        { name: "FedEx", domains: ["fedex.com"] },
        { name: "UPS", domains: ["ups.com"] },
        { name: "Chase", domains: ["chase.com"] },
        { name: "Wells Fargo", domains: ["wellsfargo.com"] },
        { name: "Bank of America", domains: ["bankofamerica.com"] },
        { name: "Payoneer", domains: ["payoneer.com"] },
        { name: "Spotify", domains: ["spotify.com"] }
    ];

    const GROUP_LIMITS = {
        syntax: 45,
        host: 40,
        transport: 18,
        identity: 35,
        content: 30,
        behavior: 25,
        file: 25
    };

    const CONTROL_CHARACTERS = /[\u0000-\u001F\u007F-\u009F]/;
    const INVISIBLE_CHARACTERS = /[\u200B-\u200F\u202A-\u202E\u2060\uFEFF]/;
    const UNICODE_MARKS = /[\u0300-\u036F]/;

    const clamp = (value, min, max) => Math.min(max, Math.max(min, value));
    const unique = values => [...new Set(values.filter(Boolean))];
    const cleanText = value => String(value ?? "").trim();

    function normalizeInput(rawValue) {
        const original = cleanText(rawValue);
        const normalized = original.replace(/[\u200B-\u200F\u2060\uFEFF]/g, "");
        const hasExplicitScheme = /^[a-z][a-z\d+.-]*:\/\//i.test(normalized);
        const candidate = hasExplicitScheme ? normalized : `https://${normalized}`;
        return {
            original,
            normalized,
            candidate,
            hadExplicitScheme: hasExplicitScheme,
            containedInvisibleCharacters: original !== normalized
        };
    }

    function extractRawHostname(value) {
        const withoutScheme = value.replace(/^[a-z][a-z\d+.-]*:\/\//i, "");
        const authority = withoutScheme.split(/[/?#]/, 1)[0] || "";
        const withoutCredentials = authority.slice(authority.lastIndexOf("@") + 1);
        if (withoutCredentials.startsWith("[")) {
            const end = withoutCredentials.indexOf("]");
            return end >= 0 ? withoutCredentials.slice(0, end + 1) : withoutCredentials;
        }
        return withoutCredentials.split(":")[0];
    }

    function isIPv4(hostname) {
        const parts = hostname.split(".");
        if (parts.length !== 4) return false;
        return parts.every(part => /^\d{1,3}$/.test(part) && Number(part) >= 0 && Number(part) <= 255);
    }

    function ipv4Kind(hostname) {
        if (!isIPv4(hostname)) return "none";
        const parts = hostname.split(".").map(Number);
        const [a, b] = parts;
        if (a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) return "private";
        if (a === 169 && b === 254) return "link-local";
        if (a === 0 || a >= 224 || (a === 100 && b >= 64 && b <= 127)) return "reserved";
        return "public";
    }

    function isIPv6(hostname) {
        return hostname.startsWith("[") && hostname.endsWith("]") && hostname.includes(":");
    }

    function isLocalHostname(hostname) {
        return hostname === "localhost" || hostname.endsWith(".localhost") || hostname.endsWith(".local") || hostname.endsWith(".internal") || hostname.endsWith(".test");
    }

    function isValidDomain(hostname) {
        if (!hostname || hostname.length > 253) return false;
        if (isIPv4(hostname) || isIPv6(hostname)) return true;
        if (hostname.includes(":") || hostname.startsWith(".") || hostname.endsWith(".")) return false;
        const labels = hostname.split(".");
        if (labels.length < 2 && !isLocalHostname(hostname)) return false;
        return labels.every(label => label.length > 0 && label.length <= 63 && /^[a-z\d](?:[a-z\d-]*[a-z\d])?$/i.test(label));
    }

    function getRegistrableDomain(hostname) {
        if (!hostname || isIPv4(hostname) || isIPv6(hostname) || isLocalHostname(hostname)) return hostname;
        const labels = hostname.toLowerCase().split(".");
        if (labels.length <= 2) return hostname.toLowerCase();
        const lastTwo = labels.slice(-2).join(".");
        if (MULTI_PART_SUFFIXES.has(lastTwo)) return labels.slice(-3).join(".");
        return lastTwo;
    }

    function getTld(hostname) {
        if (!hostname || isIPv4(hostname) || isIPv6(hostname) || isLocalHostname(hostname)) return "";
        const parts = hostname.toLowerCase().split(".");
        return parts[parts.length - 1] || "";
    }

    function getPathSegments(pathname) {
        return pathname.split("/").filter(Boolean).slice(0, MAX_PATH_SEGMENTS);
    }

    function getExtension(pathname) {
        const lastSegment = pathname.split("/").filter(Boolean).pop() || "";
        const match = lastSegment.toLowerCase().match(/\.([a-z\d]{1,12})$/);
        return match ? match[1] : "";
    }

    function entropy(value) {
        if (!value) return 0;
        const counts = new Map();
        for (const char of value) counts.set(char, (counts.get(char) || 0) + 1);
        let result = 0;
        for (const count of counts.values()) {
            const probability = count / value.length;
            result -= probability * Math.log2(probability);
        }
        return result;
    }

    function levenshtein(left, right) {
        if (left === right) return 0;
        if (!left.length) return right.length;
        if (!right.length) return left.length;
        let previous = Array.from({ length: right.length + 1 }, (_, index) => index);
        for (let i = 1; i <= left.length; i++) {
            const current = [i];
            for (let j = 1; j <= right.length; j++) {
                const cost = left[i - 1] === right[j - 1] ? 0 : 1;
                current[j] = Math.min(current[j - 1] + 1, previous[j] + 1, previous[j - 1] + cost);
            }
            previous = current;
        }
        return previous[right.length];
    }

    function tokenise(value) {
        return cleanText(value)
            .toLowerCase()
            .replace(/([a-z])([A-Z])/g, "$1 $2")
            .split(/[^a-z\d]+/i)
            .filter(Boolean);
    }

    function findBrandSignals(hostname, registrableDomain) {
        const host = hostname.toLowerCase();
        const root = registrableDomain.toLowerCase();
        const matches = [];
        const typos = [];
        const rootLabels = root.split(".");
        const rootName = rootLabels.length > 1 ? rootLabels[rootLabels.length - 2] : root;

        for (const brand of BRANDS) {
            const officialMatch = brand.domains.some(domain => host === domain || host.endsWith(`.${domain}`));
            const brandName = brand.name.toLowerCase().replace(/[^a-z\d]/g, "");
            const hostCompact = host.replace(/[^a-z\d]/g, "");
            if (!officialMatch && brandName.length >= 3 && hostCompact.includes(brandName)) matches.push(brand.name);

            for (const officialDomain of brand.domains) {
                const officialLabel = officialDomain.split(".")[0];
                if (rootName === officialLabel || officialMatch) continue;
                if (rootName.length >= 4 && Math.abs(rootName.length - officialLabel.length) <= 2) {
                    const distance = levenshtein(rootName, officialLabel);
                    if (distance > 0 && distance <= 1) {
                        typos.push({ brand: brand.name, distance });
                        break;
                    }
                }
            }
        }

        return {
            mentions: unique(matches),
            lookalikes: typos.filter((item, index, list) => list.findIndex(other => other.brand === item.brand) === index)
        };
    }

    function inspectScriptMix(rawHostname) {
        const value = rawHostname || "";
        const scripts = [];
        if (/[\u0400-\u04FF]/.test(value)) scripts.push("cyrillic");
        if (/[\u0370-\u03FF]/.test(value)) scripts.push("greek");
        if (/[\u0600-\u06FF]/.test(value)) scripts.push("arabic");
        if (/[\u4E00-\u9FFF]/.test(value)) scripts.push("cjk");
        if (/[a-z]/i.test(value)) scripts.push("latin");
        return unique(scripts);
    }

    function addCheck(checks, id, label, passed, severity, penalty, description, group) {
        checks.push({
            id,
            label,
            passed: Boolean(passed),
            severity: passed ? "none" : severity,
            penalty: passed ? 0 : penalty,
            description,
            group
        });
    }

    function invalidResult(message, original = "") {
        const check = {
            id: "url_invalid",
            label: "اعتبار آدرس",
            passed: false,
            severity: "critical",
            penalty: 100,
            description: message,
            group: "syntax"
        };
        return {
            valid: false,
            score: 0,
            status: "آدرس نامعتبر",
            riskLevel: "invalid",
            verdict: "invalid",
            protocol: "نامعتبر",
            hostname: "",
            normalizedUrl: "",
            reasons: [message],
            warnings: ["این ابزار بدون سرویس اطلاعات تهدید، وضعیت زنده دامنه را تأیید نمی‌کند."],
            checks: [check],
            details: { input: original, hostname: "", registrableDomain: "", queryCount: 0, pathDepth: 0 },
            totalPenalty: 100,
            confidence: "تحلیل ساختاری"
        };
    }

    function evaluateUrl(rawValue) {
        const input = normalizeInput(rawValue);
        const reasons = [];
        const warnings = [];
        const checks = [];

        if (!input.original) return invalidResult("لطفاً یک آدرس وارد کنید.", input.original);
        if (input.original.length > MAX_URL_LENGTH) return invalidResult("طول آدرس بیشتر از حد مجاز است.", input.original);
        if (CONTROL_CHARACTERS.test(input.original)) return invalidResult("آدرس شامل نویسه‌های کنترلی غیرمجاز است.", input.original);

        let parsed;
        try {
            parsed = new URL(input.candidate);
        } catch {
            return invalidResult("ساختار URL قابل تجزیه نیست.", input.original);
        }

        const protocol = parsed.protocol.replace(":", "").toLowerCase();
        const hostname = parsed.hostname.toLowerCase().replace(/\.$/, "");
        const rawHostname = extractRawHostname(input.normalized);
        const isIp = isIPv4(hostname) || isIPv6(hostname);
        const localHost = isLocalHostname(hostname);
        const registrableDomain = getRegistrableDomain(hostname);
        const tld = getTld(hostname);
        const pathSegments = getPathSegments(parsed.pathname);
        const queryEntries = [...parsed.searchParams.entries()].slice(0, MAX_QUERY_ITEMS);
        const queryCount = [...parsed.searchParams].length;
        const pathDepth = pathSegments.length;
        const extension = getExtension(parsed.pathname);
        const brandSignals = findBrandSignals(hostname, registrableDomain);
        const hostLabels = hostname.split(".").filter(Boolean);
        const scripts = inspectScriptMix(rawHostname);
        const hostNameLabel = isIp ? hostname : (registrableDomain.split(".")[0] || hostname);
        const hostEntropy = entropy(hostNameLabel.replace(/[^a-z\d]/g, ""));
        const decodedParts = `${parsed.pathname} ${parsed.search}`;
        const encodedCount = (decodedParts.match(/%[0-9a-f]{2}/gi) || []).length;
        const suspiciousWords = tokenise(`${hostname} ${parsed.pathname} ${parsed.search}`)
            .filter(word => SUSPICIOUS_WORDS.has(word));
        const redirectParams = queryEntries.filter(([key, value]) => {
            const normalizedKey = key.toLowerCase().replace(/[^a-z\d_]/g, "");
            return REDIRECT_KEYS.has(normalizedKey) && /^(https?:)?\/\//i.test(value);
        });
        const rawAuthority = input.normalized.replace(/^[a-z][a-z\d+.-]*:\/\//i, "").split(/[/?#]/, 1)[0] || "";
        const hasAtSign = rawAuthority.includes("@");
        const hasBackslash = input.normalized.includes("\\");
        const hasFragment = Boolean(parsed.hash);
        const hasCredentials = Boolean(parsed.username || parsed.password);
        const hasUnicodeHostname = /[^\x00-\x7F]/.test(rawHostname);
        const hasPunycode = hostname.split(".").some(label => label.startsWith("xn--"));
        const shortener = SHORTENERS.has(hostname) || [...SHORTENERS].some(domain => hostname.endsWith(`.${domain}`));
        const ipType = ipv4Kind(hostname);

        const isProtocolValid = protocol === "http" || protocol === "https";
        const isHostValid = isValidDomain(hostname);
        const urlIsValid = isProtocolValid && isHostValid;

        addCheck(checks, "url_syntax", "ساختار URL", true, "low", 0, "آدرس با قالب URL تجزیه شد.", "syntax");
        addCheck(checks, "protocol_supported", "پروتکل پشتیبانی‌شده", isProtocolValid, "critical", 45, "فقط پروتکل‌های HTTP و HTTPS برای بررسی وب پشتیبانی می‌شوند.", "syntax");
        addCheck(checks, "hostname_format", "ساختار دامنه", isHostValid, "critical", 45, "نام میزبان باید قالب معتبر دامنه یا IP داشته باشد.", "syntax");
        addCheck(checks, "url_length", "طول آدرس", input.original.length <= 2048, "medium", 5, "آدرس‌های بسیار طولانی می‌توانند برای پنهان‌کردن مقصد یا داده‌های غیرمعمول استفاده شوند.", "syntax");
        addCheck(checks, "control_characters", "نویسه‌های کنترلی", true, "low", 0, "نویسه کنترلی غیرمجاز پیدا نشد.", "syntax");
        addCheck(checks, "invisible_characters", "نویسه‌های نامرئی", !input.containedInvisibleCharacters, "high", 15, "نویسه‌های نامرئی از ورودی حذف شدند؛ وجود آن‌ها می‌تواند برای فریب بصری استفاده شود.", "syntax");
        addCheck(checks, "backslash", "پسوند و جداکننده‌ها", !hasBackslash, "medium", 8, "وجود بک‌اسلش در URL می‌تواند باعث تفسیر متفاوت مسیر در بعضی سامانه‌ها شود.", "syntax");
        addCheck(checks, "userinfo", "اطلاعات ورود در URL", !hasCredentials, "high", 18, "وجود نام کاربری یا رمز عبور در بخش authority آدرس می‌تواند مقصد واقعی را پنهان کند.", "syntax");
        addCheck(checks, "at_sign", "علامت @ در ورودی", !hasAtSign, "medium", 7, "علامت @ ممکن است برای شبیه‌سازی دامنه معتبر پیش از مقصد واقعی استفاده شود.", "syntax");

        addCheck(checks, "https", "اتصال HTTPS", protocol === "https", "medium", 10, "HTTPS ارتباط را رمزگذاری می‌کند، اما به‌تنهایی معتبر یا امن بودن سایت را ثابت نمی‌کند.", "transport");
        addCheck(checks, "unusual_port", "شماره پورت", !parsed.port || ["80", "443"].includes(parsed.port), "medium", 7, "استفاده از پورت غیرمعمول ممکن است نیازمند بررسی بیشتر باشد.", "transport");
        addCheck(checks, "ip_address", "میزبانی با IP", !isIp, "medium", 8, "استفاده مستقیم از IP به‌جای دامنه در لینک‌های عمومی می‌تواند غیرمعمول باشد.", "host");
        addCheck(checks, "private_address", "آدرس محلی یا خصوصی", !localHost && ipType !== "private" && ipType !== "link-local" && ipType !== "reserved", "high", 16, "آدرس محلی، خصوصی یا رزروشده برای سرویس عمومی قابل ارزیابی نیست.", "host");
        addCheck(checks, "domain_label_count", "تعداد بخش‌های دامنه", isIp || hostLabels.length <= 5, "low", 4, "تعداد زیاد زیردامنه‌ها می‌تواند تشخیص دامنه اصلی را دشوار کند.", "host");
        addCheck(checks, "domain_length", "طول نام میزبان", hostname.length <= 80, "medium", 6, "نام میزبان طولانی و غیرمعمول است.", "host");
        addCheck(checks, "label_length", "طول برچسب‌های دامنه", hostLabels.every(label => label.length <= 40), "medium", 6, "یکی از بخش‌های دامنه بسیار طولانی است.", "host");
        addCheck(checks, "high_risk_tld", "پسوند دامنه", !HIGH_RISK_TLDS.has(tld), "medium", 8, "پسوند دامنه در فهرست محدود پسوندهای نیازمند احتیاط قرار دارد؛ این مورد به‌تنهایی نشانه فیشینگ نیست.", "host");
        addCheck(checks, "shortener", "سرویس کوتاه‌کننده لینک", !shortener, "medium", 9, "لینک کوتاه‌شده مقصد نهایی را از روی خود URL نشان نمی‌دهد.", "identity");
        addCheck(checks, "punycode", "دامنه Punycode", !hasPunycode, "medium", 8, "دامنه Punycode ممکن است برای نمایش نویسه‌های بین‌المللی یا شبیه‌سازی حروف استفاده شود.", "identity");
        addCheck(checks, "unicode_host", "نویسه‌های غیرلاتین در دامنه", !hasUnicodeHostname || scripts.length <= 1, "medium", 6, "ترکیب نویسه‌های چند خط نوشتاری در نام دامنه می‌تواند برای جعل ظاهری به کار رود.", "identity");
        addCheck(checks, "mixed_scripts", "ترکیب خط‌های نوشتاری", scripts.length <= 1 || !scripts.includes("latin"), "medium", 7, "ترکیب خط لاتین با خط‌های نوشتاری دیگر در یک نام میزبان مشکوک است.", "identity");
        addCheck(checks, "brand_mention", "نام برند در دامنه", brandSignals.mentions.length === 0, "high", 14, brandSignals.mentions.length ? `نام برند ${brandSignals.mentions.join("، ")} در دامنه‌ای غیر از دامنه رسمی آن دیده شد.` : "نام برند شناخته‌شده‌ای در دامنه غیررسمی شناسایی نشد.", "identity");
        addCheck(checks, "brand_lookalike", "شباهت املایی به برند", brandSignals.lookalikes.length === 0, "high", 15, brandSignals.lookalikes.length ? `دامنه از نظر املایی به ${brandSignals.lookalikes.map(item => item.brand).join("، ")} شباهت دارد.` : "شباهت املایی واضحی به برندهای فهرست‌شده پیدا نشد.", "identity");
        addCheck(checks, "host_entropy", "الگوی نام میزبان", hostEntropy < 4.2 || hostNameLabel.length < 12, "low", 5, "نام اصلی دامنه دارای الگوی نسبتاً تصادفی است.", "host");

        const suspiciousWordCount = unique(suspiciousWords).length;
        addCheck(checks, "suspicious_words", "واژه‌های حساس در آدرس", suspiciousWordCount < 2, "medium", suspiciousWordCount >= 4 ? 12 : 7, "وجود واژه‌هایی مانند ورود، تأیید حساب یا پرداخت به‌تنهایی اثبات فیشینگ نیست، اما می‌تواند نیازمند بررسی باشد.", "content");
        addCheck(checks, "redirect_parameters", "پارامتر تغییر مسیر", redirectParams.length === 0, "medium", 9, "یک یا چند پارامتر URL به مقصد دیگری اشاره می‌کند و ممکن است مسیر نهایی را پنهان کند.", "behavior");
        addCheck(checks, "query_volume", "تعداد پارامترها", queryCount <= 12, "low", 4, "تعداد پارامترهای URL غیرمعمول است.", "content");
        addCheck(checks, "encoded_content", "محتوای کدگذاری‌شده", encodedCount <= 8, "low", 4, "تعداد زیادی از نویسه‌های مسیر یا پرس‌وجو به شکل درصدی کدگذاری شده‌اند.", "content");
        addCheck(checks, "path_depth", "عمق مسیر", pathDepth <= 8, "low", 4, "مسیر URL طولانی و چندلایه است.", "content");
        addCheck(checks, "fragment", "بخش Fragment", !hasFragment, "low", 2, "وجود بخش بعد از # معمولاً مقصد سرور را تغییر نمی‌دهد، اما ممکن است برای فریب رابط کاربری استفاده شود.", "content");
        addCheck(checks, "dangerous_extension", "پسوند فایل اجرایی", !DANGEROUS_EXTENSIONS.has(extension), "critical", 18, "آدرس به پسوندی اشاره می‌کند که می‌تواند فایل اجرایی یا قابل اجرای اسکریپت باشد.", "file");
        addCheck(checks, "archive_extension", "فایل فشرده", !ARCHIVE_EXTENSIONS.has(extension), "medium", 6, "فایل فشرده می‌تواند محتویات دیگری را پنهان کند؛ این مورد به‌تنهایی مخرب بودن فایل را ثابت نمی‌کند.", "file");

        if (input.containedInvisibleCharacters) warnings.push("نویسه‌های نامرئی از ورودی حذف شدند؛ قبل از باز کردن لینک، مقصد را با دقت بررسی کنید.");
        if (shortener) warnings.push("مقصد نهایی لینک کوتاه‌شده در این تحلیل باز نشده است.");
        if (hasPunycode || hasUnicodeHostname) warnings.push("نمایش بین‌المللی دامنه ممکن است با حروف مشابه ظاهری همراه باشد.");
        if (brandSignals.mentions.length || brandSignals.lookalikes.length) warnings.push("شباهت به نام برند فقط یک علامت هشدار است و جعل هویت را به‌تنهایی اثبات نمی‌کند.");
        if (localHost || ipType === "private" || ipType === "link-local" || ipType === "reserved") warnings.push("این نشانی برای ارزیابی یک وب‌سایت عمومی مناسب نیست.");
        warnings.push("این نسخه از تحلیل ساختاری و قواعد محلی استفاده می‌کند و به پایگاه‌های زنده فیشینگ، سابقه دامنه یا محتوای صفحه دسترسی ندارد.");

        const groupTotals = {};
        for (const check of checks) {
            if (!check.passed && check.penalty > 0) {
                groupTotals[check.group] = (groupTotals[check.group] || 0) + check.penalty;
            }
        }

        let totalPenalty = 0;
        for (const [group, value] of Object.entries(groupTotals)) {
            totalPenalty += Math.min(value, GROUP_LIMITS[group] || 20);
        }
        totalPenalty = clamp(totalPenalty, 0, 100);

        const score = urlIsValid ? clamp(100 - totalPenalty, 0, 100) : 0;
        const hasHighSeverityFinding = checks.some(check => !check.passed && (check.severity === "critical" || check.severity === "high"));
        const requiresExtraReview = shortener || isIp || hasPunycode || hasUnicodeHostname || HIGH_RISK_TLDS.has(tld);
        const riskLevel = !urlIsValid
            ? "invalid"
            : hasHighSeverityFinding || score < 55
                ? "high"
                : score >= 80 && !requiresExtraReview
                    ? "low"
                    : "medium";
        const status = riskLevel === "invalid"
            ? "آدرس نامعتبر"
            : riskLevel === "low"
                ? "نشانه آشکار خطر پیدا نشد"
                : riskLevel === "medium"
                    ? "نیازمند بررسی بیشتر"
                    : "چندین نشانه پرخطر شناسایی شد";

        for (const check of checks) {
            if (!check.passed && check.severity !== "info") reasons.push(check.description);
        }

        if (reasons.length === 0) reasons.push("در بررسی ساختاری این آدرس، نشانه پرخطری از قواعد فعال پیدا نشد.");

        return {
            valid: urlIsValid,
            score,
            status,
            riskLevel,
            verdict: riskLevel,
            protocol,
            hostname,
            normalizedUrl: parsed.href,
            reasons: unique(reasons),
            warnings: unique(warnings),
            checks,
            details: {
                input: input.original,
                hostname,
                registrableDomain,
                tld,
                protocol,
                port: parsed.port || "default",
                isIpAddress: isIp,
                ipType,
                isLocalHostname: localHost,
                isShortened: shortener,
                hasPunycode,
                hasUnicodeHostname,
                brandMentions: brandSignals.mentions,
                brandLookalikes: brandSignals.lookalikes,
                suspiciousWords: unique(suspiciousWords),
                queryCount,
                pathDepth,
                extension,
                encodedCharacterCount: encodedCount,
                hostnameEntropy: Number(hostEntropy.toFixed(2)),
                redirectParameterCount: redirectParams.length,
                scriptTypes: scripts
            },
            totalPenalty,
            confidence: "تحلیل ساختاری؛ بدون اعتبارسنجی زنده تهدید"
        };
    }

    function analyze(value) {
        try {
            return evaluateUrl(value);
        } catch (error) {
            return invalidResult("هنگام تحلیل آدرس، خطای پیش‌بینی‌نشده رخ داد.", cleanText(value));
        }
    }

    function getCapabilities() {
        return [
            "URL parsing and normalization",
            "Protocol and hostname validation",
            "IP address and local-network detection",
            "Suspicious hostname and TLD heuristics",
            "Punycode and mixed-script indicators",
            "Brand impersonation and typo-squatting heuristics",
            "URL shortener identification",
            "Redirect parameter inspection",
            "Sensitive keyword and path inspection",
            "Executable and archive extension detection",
            "Explainable checks and grouped risk scoring"
        ];
    }

    const api = Object.freeze({
        analyze,
        version: VERSION,
        description: "A local, explainable heuristic URL risk analyzer.",
        capabilities: getCapabilities()
    });

    const root = typeof window !== "undefined" ? window : globalThis;
    root.URLAnalyzer = api;
})();
