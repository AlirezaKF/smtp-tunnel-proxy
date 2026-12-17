# SMTP Tunnel Proxy — راهنمای فارسی

**نسخه جاری: 1.3.3** · [راهنمای انگلیسی](README.md) · [مستندات فنی](TECHNICAL.md) · [تاریخچه تغییرات](CHANGELOG.md) · [نسخه‌ها](https://github.com/AlirezaKF/smtp-tunnel-proxy/releases)

این پروژه یک پراکسی TCP مبتنی بر Python است که SOCKS5 محلی، TLS احراز هویت‌شده و انتقال باینری روی اتصال‌های پایدار را فراهم می‌کند. حالت Normal و Reverse روی IPv4 و IPv6 پشتیبانی می‌شوند. در نسخه 1.3.3 زمان‌بندی فریم‌ها و کنترل صف TCP در Reverse اصلاح شده‌اند، بدون تغییر پروتکل FC1.

این ابزار VPN لایه IP یا سرور ایمیل نیست. SOCKS5 UDP ASSOCIATE پشتیبانی نمی‌شود و سرعت یا دسترسی روی همه شبکه‌ها تضمین نمی‌شود. استفاده باید مجاز باشد.

## ۱. معماری و انتخاب خانواده IP

| حالت | سمت دریافت ترافیک کاربر | سمت خروجی اینترنت | برقرارکننده اتصال TCP تانل |
|---|---|---|---|
| Normal | Client (`client.py`) | Server (`server.py`) | Client |
| Reverse | Access (`client.py`) | Exit (`server.py`) | Exit |

در Reverse، Access گواهی و کلید TLS را نگه می‌دارد و Exit آن را اعتبارسنجی می‌کند. داده در هر دو جهت جریان دارد. لازم نیست Exit پورت ورودی تانل داشته باشد.

| خانواده اتصال بیرونی | مقدار `--listen-host` | مقصد اتصال |
|---|---|---|
| IPv4 | `0.0.0.0` یا IPv4 محلی | دامنه با رکورد A یا در Reverse آدرس IPv4 |
| IPv6 | `::` یا IPv6 محلی | دامنه با رکورد AAAA یا در Reverse آدرس IPv6 |

آدرس بیرونی تانل و آدرس مقصد درخواست SOCKS5 مستقل هستند. اگر Exit مسیر IPv6 داشته باشد، حتی از طریق تانل IPv4 می‌توان به مقصد IPv6 رسید؛ عکس آن هم ممکن است. روی IPv6 wildcard به پذیرش خودکار IPv4 تکیه نکن. برای هر دو خانواده، bind و مسیر و فایروال را جداگانه بررسی کن. دامنه دارای A و AAAA نیز تضمین نمی‌کند که بهترین مسیر خودکار انتخاب شود.

اگر در Reverse به IP مشخص وصل می‌شوی، نام TLS باید همان دامنه درج‌شده در گواهی باشد (`--reverse-domain`). آدرس IPv6 در فیلد host به‌صورت رشته داخل کوتیشن و بدون براکت وارد می‌شود.

## ۲. نصب جدید

پیش‌نیازها: Linux با systemd، Python 3.8 به بالا (ترجیحاً نسخه‌ای با پشتیبانی امنیتی جاری، مانند 3.11+)، مسیر قابل دسترسی و گواهی معتبر. SOCKS5 محلی احراز هویت کاربر ندارد و باید روی loopback یا شبکه‌ای محدود قرار گیرد.

روی هر میزبان کد انتشار مشخص را دریافت و پیش از اجرا بررسی کن:

```bash
git clone --branch v1.3.3 --single-branch https://github.com/AlirezaKF/smtp-tunnel-proxy.git
cd smtp-tunnel-proxy
```

تمام دامنه‌ها و IPهای مثال، نمونه مستنداتی هستند؛ جایگزینشان کن. بازه‌های `192.0.2.0/24` و `2001:db8::/32` برای مثال هستند و آدرس عملیاتی نیستند.

### Normal

روی Server (نمونه IPv4):

```bash
sudo bash install.sh --role server --hostname mail.example.com \
  --listen-host 0.0.0.0 --listen-port 587 --export-client-package
```

برای IPv6 مقدار `--listen-host '::'` و رکورد DNS متناسب را تنظیم کن. اگر بسته Client در نصب ساخته نشد:

```bash
sudo smtp-tunnel-adduser example-user --output-dir /root
sudo systemctl restart smtp-tunnel
```

بسته خروجی را امن به Client منتقل کن و آنجا اجرا کن:

```bash
sudo bash install.sh --role client \
  --from-package /root/smtp-tunnel-client-example-user.tar.gz
```

بسته حاوی اطلاعات احراز هویت است؛ آن را منتشر نکن. در نصب دستی Client از نام دامنه منطبق با گواهی، Secret و در صورت استفاده از CA خصوصی از فایل CA عمومی استفاده کن. نبود CA اختصاصی به معنی اعتبارسنجی با CA سیستم است، نه خاموش کردن بررسی TLS.

### Reverse

یک Secret قوی ایجاد و همان را به‌صورت امن به میزبان دوم منتقل کن:

```bash
sudo sh -c 'umask 077; python3 -c "import secrets; print(secrets.token_urlsafe(32))" > /root/reverse.secret'
```

روی Access (مثال IPv4 با Let's Encrypt):

```bash
sudo bash install.sh --role client --mode reverse-listen \
  --listen-host 0.0.0.0 --reverse-port 587 \
  --reverse-domain access.example.com \
  --reverse-cert-mode letsencrypt --letsencrypt-challenge http-01 \
  --letsencrypt-email admin@example.com \
  --allowed-dialer-ip 192.0.2.20 \
  --username example-user --secret-file /root/reverse.secret \
  --socks-host 127.0.0.1 --socks-port 1080 \
  --production-reverse-tuning --non-interactive --yes
```

دامنه، ایمیل و IP مستنداتی را جایگزین کن. برای IPv6 از `--listen-host '::'` و آدرس واقعی IPv6 سمت Exit در `--allowed-dialer-ip` استفاده کن. در HTTP-01، دامنه و پورت ۸۰ عمومی باید قابل دسترسی باشند. روش DNS-01، گواهی موجود یا CA خصوصی نیز پشتیبانی می‌شود؛ توضیح جزئیات در [راهنمای انگلیسی](README.md#reverse-mode) آمده است. هر دو خانواده فایروال و مسیر DNS را بررسی کن.

روی Exit:

```bash
sudo bash install.sh --role server --mode reverse-dial \
  --reverse-host access.example.com --reverse-port 587 \
  --reverse-domain access.example.com --tls-verify-mode system-ca \
  --username example-user --secret-file /root/reverse.secret \
  --production-reverse-tuning --non-interactive --yes
```

در حالت CA خصوصی، `--tls-verify-mode private-ca --reverse-ca-cert /path/to/ca.crt` را به‌جای system-ca استفاده کن. کلید خصوصی Access نباید به Exit منتقل شود. mTLS هنوز پیاده نشده است.

## ۳. پروفایل پیشنهادی Reverse

با گزینه اختیاری `--production-reverse-tuning` در نصب جدید، نقطه شروع زیر پیشنهاد می‌شود:

```yaml
tunnel:
  connections: 8
  adaptive_connections: true
  min_connections: 4
  max_connections: 8
  scale_up_active_channels: 2
  scale_down_idle_seconds: 180
  keepalive_interval: 90
  keepalive_timeout: 240
performance:
  profile: throughput
metrics:
  enabled: true
  log_interval: 30
  verbose: false
transport:
  reverse_flow_control: true
  reverse_fair_scheduling: true
  reverse_load_aware_selection: false
  reverse_notsent_lowat: 262144
  reverse_tcp_congestion: system
logging:
  log_destinations: false
  log_session_events: true
  log_metrics: true
```

۴ تا ۸ Session پیشنهاد اولیه است، نه بهترین مقدار اثبات‌شده برای تمام شبکه‌ها. تنظیم تعداد Session در Exit انجام می‌شود. در حالت adaptive مقدار `connections` جایگزین حالت fixed است. گزینه قدیمی `scale_up_bytes_per_second` فقط برای سازگاری پذیرفته می‌شود. انتخاب آزمایشی Session بر اساس بار، به دلیل افت بعضی نتایج، غیرفعال است. `system` الگوریتم کنترل ازدحام فعلی سیستم را نگه می‌دارد؛ پروژه تنظیم سراسری BBR یا CUBIC را تغییر نمی‌دهد. پیش‌فرض‌های عمومی Normal و کانفیگ کاربران قبلی تغییر نمی‌کنند.

## ۴. بررسی و استفاده

روی هر میزبان:

```bash
systemctl is-active smtp-tunnel
systemctl is-enabled smtp-tunnel
sudo journalctl -u smtp-tunnel -n 30 --no-pager
```

روی Client یا Access:

```bash
curl -fsS --noproxy '' -x socks5h://127.0.0.1:1080 https://example.com/ -o /dev/null
```

روی Exit در حالت Reverse:

```bash
ss -tin state established '( dport = :587 )'
sudo journalctl -u smtp-tunnel --since '10 minutes ago' --no-pager | grep 'Reverse status:'
```

پورت مثال را با پورت خودت جایگزین کن. برنامه کاربر یا frontend VPN می‌تواند درخواست‌های TCP را به SOCKS5 محلی بدهد. UDP از این پراکسی عبور نمی‌کند. سرعت درخواست کوچک و بزرگ روی دستگاه نهایی را جداگانه بسنج.

## ۵. آپدیت و بازگشت

برای نصب استاندارد، به‌جای پاک کردن کانفیگ یا اجرای نصب مجدد، از Updater همان انتشار استفاده کن. روی هر میزبان مربوطه اجرا شود؛ در Reverse ابتدا Access و سپس Exit:

```bash
REF=v1.3.3
curl -fsSL "https://raw.githubusercontent.com/AlirezaKF/smtp-tunnel-proxy/$REF/smtp-tunnel-update" -o /tmp/smtp-tunnel-update
sudo bash /tmp/smtp-tunnel-update --ref "$REF"
```

Updater کد را مرحله‌بندی، اعتبارسنجی و پشتیبان‌گیری می‌کند و سرویس را راه‌اندازی مجدد می‌کند. تنظیمات زنده، کاربران، گواهی‌ها، فایروال و unit سرویس تغییر نمی‌کنند. هنگام خطای راه‌اندازی تشخیص‌داده‌شده، بازگشت خودکار انجام می‌شود؛ اتصال و انتقال واقعی نیز باید بررسی شوند. نام سرویس یا مسیر نصب سفارشی به تطبیق دستی نیاز دارد. `--source-dir /path/to/repository` برای سورس محلی قابل استفاده است.

برای Rollback از مسیر واقعی که Updater چاپ می‌کند استفاده کن؛ نمونه (مسیر را جایگزین کن):

```bash
sudo bash /var/backups/smtp-tunnel/UPDATE_BACKUP/rollback.sh
```

Rollback کد، تغییر جداگانه کانفیگ را برنمی‌گرداند. ری‌استارت هر میزبان Channelهای فعال را قطع می‌کند. اگر سرویس فعال‌سازی در بوت شده و شبکه و فایروال و frontend پایدار باشند، پس از بوت دوباره می‌تواند متصل شود؛ این شرایط را پیش از اتکا به بازیابی خودکار بررسی کن.

## ۶. عیب‌یابی

| مشکل | اقدام |
|---|---|
| اتصال برقرار نمی‌شود | DNS A/AAAA، آدرس bind، مسیر و فایروال متناسب را بررسی کن. |
| خطای TLS یا Auth | نام و اعتبار گواهی، CA یا fingerprint، Secret، username و ساعت میزبان‌ها را بررسی کن. |
| همه Sessionها ناگهان قطع می‌شوند | PID، زمان شروع سرویس، systemd timer، cron و Watchdogهای خارجی هر دو میزبان را بررسی کن. تغییر IP یک سرویس جانبی لزوماً دلیل ری‌استارت کل تانل نیست. |
| سرعت ناپایدار | درخواست‌های کوچک و بزرگ، صف TCP، RTT و نسبت بایت‌های Retransmission را در بار واقعی بررسی کن. |
| تعداد Session بالا می‌ماند | Channelهای طولانی می‌توانند مانع کاهش تعداد اتصال شوند؛ قبل از کاهش سقف بار واقعی را بررسی کن. |

برای بررسی کانفیگ، با Python محیط نصب‌شده برنامه متناسب با نقش را همراه با `--check -c /etc/smtp-tunnel/config.yaml` اجرا کن. لاگ خلاصه حتی با `verbose: false` شامل آمار تفاضلی TCP و بیشینه زمان انتظار صف است. این شاخص‌ها نه Packet Loss مستقیم هستند و نه تأخیر کامل کاربر. راهنمای بیشتر در [مستندات فنی](TECHNICAL.md).

## ۷. آزمایش و امنیت

```bash
python -m pip install -r requirements.txt
python -m unittest discover -s tests -p 'test_*.py' -v
bash tests/test_update.sh
bash tests/test_installer.sh
```

تست‌های TCP/TLS محلی IPv4 و IPv6، صحت داده، Scheduler، Updater و تنظیمات Installer را بررسی می‌کنند. [نتایج آزمایشگاهی و مشاهده واقعی بدون اطلاعات شناسایی‌کننده](docs/BENCHMARKS.md) را ببین. این نتایج تضمین سرعت WAN نیستند.

Secret، بسته Client، کانفیگ عملیاتی، کلید خصوصی، IPهای واقعی و لاگ خام را منتشر نکن. [سیاست امنیتی](SECURITY.md) و [مجوز GPL-3.0](LICENSE) را ببین.
