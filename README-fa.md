# osintforge

[![CI](https://github.com/pixel24-0/osintforge/actions/workflows/ci.yml/badge.svg)](https://github.com/pixel24-0/osintforge/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-3fb950.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Kali%20%2F%20Debian-blue.svg)](#نصب)
[![Python](https://img.shields.io/badge/python-3.8%2B-3776ab.svg)](#پیش‌نیاز)
[![Modules](https://img.shields.io/badge/ماژول%20OSINT-20-f85149.svg)](#۲۰-ماژول)

**فریم‌ورک OSINT عمیق برای کالی لینوکس — ۲۰ ماژول زنده، صفر وابستگی، ساخته‌شده برای هک اخلاقی و باگ‌بانتی.** فقط لیست لینک نیست: هر ماژول درخواست واقعی می‌زنه، پاسخ واقعی رو پارس می‌کنه و خروجی ساختاریافته می‌ده — به‌اضافه‌ی یک اورکستراتور که همه را یک‌جا اجرا و گزارش JSON/HTML می‌سازه.

> 🇬🇧 نسخه انگلیسی: [README.md](README.md)

## ۲۰ ماژول

| ماژول | تارگت | واقعاً چه‌کار می‌کنه |
|---|---|---|
| `dnsrecon` | دامنه | رزولور DNS دست‌ساز (UDP-53 + **فال‌بک DNS-over-HTTPS**): همه رکوردها، SPF/DMARC/**سوییپ سلکتور DKIM**، CAA، DNSKEY، ۱۴ پروب SRV، PTR، **تلاش AXFR**، بروت سابدامین با ۳۶۰ اسم |
| `subdomains` | دامنه | ادغام **۶ منبع passive**: crt.sh، AlienVault OTX، HackerTarget، Wayback، urlscan، RapidDNS + چک لایو |
| `webscan` | URL | ممیزی هدرهای امنیتی (۶ هدر + عواقب)، **پارس گواهی TLS**، انگشت‌نگاری ۱۲ موتور وب، چک بازتاب CORS، robots/sitemap، پروب مودبانه فایل‌های رایج |
| `takeover` | هاست‌ها | **انگشت‌نگاری ۱۵ سرویس برای سابدامین‌تیک‌اور** (GitHub Pages، S3، Heroku، Azure، Fastly…) با CNAME + امضای بدنه |
| `wayback` | دامنه | معدن URL های تاریخی: فایل‌های جالب، مسیرهای حساس، پارامترهای یکتا |
| `ipinfo` | IP/دامنه | جئو + ASN + ISP با ipwho.is (فال‌بک ip-api)، فلگ proxy/hosting، PTR، **مالکیت IP با RDAP** |
| `whois` | دامنه | RDAP (همیشه کار می‌کنه) **+ whois خام پورت-۴۳** با استخراج فیلدها |
| `dorks` | دامنه | **۲۵ دورک عمیق باگ‌بانتی** (env/config، بکاپ، پنل ادمین، توکن، استوریج ابری، رد stealer…) — لینک آماده‌کلیک |
| `email` | ایمیل/دامنه | سینتکس + **قابل‌دریافت‌بودن با MX**، وجود Gravatar، **۱۰ الگوی permutation**، لیست disposable، لینک‌های رجیستری نشتی |
| `usernames` | یوزرنیم | چک حضور در **۴۵ پلتفرم** با فیلتر مثبت‌کاذب مخصوص هر سایت |
| `social` | یوزرنیم | بایو/اعضای تله‌گرام لایو، حفاری عمیق GitHub (**ایمیل‌های commit**، ارگ‌ها)، متادیتای یوتیوب + ۱۴ لینک پیوت |
| `people` | اسم | کیت پیوت دستی دسته‌بندی‌شده: people-search، حرفه‌ای/آکادمیک، رجیستری‌ها، اخبار — با `--city` دقیق‌تر |
| `phone` | شماره | پارس + کد کشور، **هیوریستیک اپراتور موبایل ایران** (همراه اول/ایرانسل/رایتل)، کیت ۹ پیوت |
| `metadata` | فایل | **پیاده‌روی EXIF خالص‌پایتون با GPS → لینک گوگل‌مپ**، متادیتای PDF/Office، چانک‌های PNG |
| `darkweb` | کوئری/onion | **جستجوی اهمیا از کلیرنت**، پروب مستقیم `.onion` **از طریق Tor SOCKS5 محلی**، لینک ردیاب‌های رنسام‌ور |
| `leaks` | ایمیل/دامنه | رجیستری‌های نشتی + دورک‌های GitHub — شمردن و تحویل به مسیر درست، **هیچ‌وقت پسورد نمی‌کشه** |
| `crypto` | آدرس | **BTC لایو با Blockstream**: موجودی، تعداد tx، بازه فعالیت، سرنخ نهاد؛ لینک‌های ETH |
| `company` | شرکت/دامنه | رجیستری‌های شرکتی، **جستجوی متنی SEC EDGAR**، هوش استک فنی از آگهی‌های شغلی |
| `githubrecon` | کاربر/ارگ/دامنه | جزئیات کاربر/ارگ، اعضای عمومی، ریپوها، **ایمیل‌های commit**، دورک‌های code-search |
| `scan` | هاست | **اسکن TCP connect بدون وابستگی** با گرفتن بنر (فقط هاست‌های درون‌scope — nmap هنوز پادشاهه) |

## یک دستور، یک گزارش

```bash
python3 osintforge.py example.com                      # ست پیش‌فرض دامنه (۱۰ ماژول)
python3 osintforge.py example.com --all                # همه‌چیز
python3 osintforge.py example.com --fast               # رد کردن بخش‌های کند
python3 osintforge.py example.com --modules subdomains,webscan,takeover
python3 osintforge.py @username --type username        # سوییپ هویت
python3 osintforge.py "+989121234567" --type phone     # پیوت تلفن
python3 osintforge.py photo.jpg --type file            # جیوانت EXIF/GPS
python3 osintforge.py example.com --json out.json --html report.html
```

هر ماژول تکی هم همین‌طور اجرا می‌شه: `python3 modules/subdomains.py example.com --json subs.json`

## نصب

```bash
git clone https://github.com/pixel24-0/osintforge.git
cd osintforge
./install.sh                 # osintforge + ۲۰ شورتکات در ~/.local/bin
osintforge example.com --fast
osint-subdomains target.ir   # یا هر ماژول مستقیم
```

**پیش‌نیاز:** فقط Python 3.8+ — کل فریم‌ورک **stdlib خالصه**. اختیاری: دیمن Tor فعال برای پروب مستقیم onion در ماژول darkweb.

## تصمیم‌های طراحی

* **استک DNS دست‌ساز** — سازنده‌ی کوئری + پارسر پاسخ (فشرده‌سازی اسم، MX/TXT/SOA/SRV/CAA/DNSKEY) که DNS هیچ‌وقت به ابزار سیستمی وابسته نباشه؛ فال‌بک خودکار DoH وقتی UDP-53 بلاکه.
* **همه‌جا منبع رایگان و بی‌کلید** — هر ماژول بدون هیچ تنظیمی کار می‌کنه. جایی که کلید عمق می‌ده (code search گیت‌هاب)، ماژول خودش می‌گه و دقیق‌ترین دورک مرورگر رو می‌ده.
* **خروجی ساختاریافته** — هر ماژول لیست دیکشنری برمی‌گردونه؛ اورکستراتور از همین داده، ترمینال رنگی + JSON + گزارش HTML تیره‌ی خودکفا می‌سازه.
* **مودبانه به‌صورت پیش‌فرض** — به‌ازای هر سوال یک درخواست، تایم‌اوت سخت، کانکارنسی محدود، پروب HTTP فقط یک GET به‌ازای هر مسیر.

## اخلاق

`osintforge` فقط **داده‌ی عمومی** جمع می‌کنه — رکوردهای DNS، پاسخ‌های HTTP، آرشیوها و APIهای عمومی رایگان. هیچ‌وقت حمله نمی‌کنه، احراز هویت رو دور نمی‌زنه، پسورد نمی‌کشه و خودش رو پنهان نمی‌کنه. فقط روی دارایی‌های خودت، scope مجاز باگ‌بانتی یا CTF استفاده کن. هر چیز دیگه مسئولیت خودته، نه ابزار.

## تست‌شده

* ۲۰ تست واحد آفلاین (ساخت **و** پارس پکت DNS، فیلتر whois، permutation ایمیل، پارس تلفن، انگشت‌نگاری تیک‌اور، اعتبارسنجی آدرس کریپتو، HTML گزارش) — `python3 tests/run_tests.py`
* تست دود `--live` روی اندپوینت‌های واقعی (crt.sh، ipwho.is، DoH)
* در توسعه، لایو تأیید شده: شمارش سابدامین روی یک دامنه‌ی واقعی ایرانی (۵ هاست زنده)، سوییپ یوزرنیم (۱۹ مورد واقعی برای `torvalds`)، آدرس genesis ساتوشی (۵۷.۷ BTC دریافتی)، ممیزی هدر example.com
* CI روی Ubuntu 22.04 و 24.04 هر پوش را تست می‌کند

## مجوز

MIT — [LICENSE](LICENSE). نویسنده: Farbod ([@pixel24-0](https://github.com/pixel24-0)).
