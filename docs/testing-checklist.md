# Manual QA & End-to-End Testing Checklist — `infra-node`

Dokumen ini berisi seluruh skenario pengujian *end-to-end* (happy path, negative/edge case, keamanan, RBAC, dan kenyamanan UX) untuk memastikan `infra-node` stabil, aman, dan nyaman dipakai di workflow DevOps sehari-hari.

**Cara pakai:** Centang (`[x]`) setiap skenario setelah diverifikasi di environment lab/staging (VPS + Proxmox VE + minimal 2 Debian/Ubuntu target hosts). Urutan bagian disusun mengikuti alur setup dari nol agar saling menyambung.

---

## 0. Automated Verification & Service Sanity (Pra-Test UI)

- [ ] **Automated Go tests & vet:**
  ```sh
  cd otherDashboard/infra-node
  go vet ./...
  go test ./...
  ```
  *Expected:* Semua paket lulus (`ok`), nol warning `vet`.
- [ ] **Kit drift check:**
  ```sh
  cd otherDashboard/kit
  go run ./cmd/kitcheck
  ```
  *Expected:* `0 to fix`.
- [ ] **Frontend JS syntax check:**
  ```sh
  node --check web/static/app.js
  node --check web/static/builder.js
  node --check web/static/blueprints.js
  node --check web/static/snapshots.js
  ```
  *Expected:* Keluar dengan kode 0 tanpa syntax error.
- [ ] **Service & permission hardening (VPS):**
  - `systemctl status infra-node` → `active (running)` sebagai user `infra-node` (bukan `root`).
  - `ls -ld /var/lib/infra-node` → `drwx------` (`0700`).
  - `ss -ltn | grep 8095` → hanya bind di `127.0.0.1:8095` (tidak ekspos ke `0.0.0.0`).
  - `sudo -u infra-node ansible --version` dan `sudo -u infra-node terraform version` keduanya terbaca di `PATH`.
- [ ] **Graceful degradation tanpa binary (opsional lab):**
  - Saat `ansible` atau `terraform` belum terpasang, halaman tetap tampil normal dengan 1 kalimat instruksi instalasi dan fitur lain (Hosts, Users, Settings, live preview Task Builder) tetap bekerja.

---

## 1. Autentikasi, Mandatory TOTP, Session & RBAC

### 1.1 Login & TOTP Enrollment
- [ ] **Unauthenticated API deny:** Akses `/api/hosts`, `/api/users`, `/api/code`, `/api/machines` tanpa cookie → semuanya menjawab `401 Unauthorized` (tanpa membocorkan apakah route ada atau tidak).
- [ ] **First-time login + mandatory TOTP:** Login sebagai admin baru → muncul layar setup QR/secret TOTP **sebelum** cookie session diberikan; masukkan kode 6-digit valid → masuk ke dashboard.
- [ ] **TOTP replay rejection:** Logout lalu login ulang memakai kode 6-digit yang sama di window 30 detik yang sama → ditolak.
- [ ] **Rate limiting login:** Salah password/OTP berulang kali → muncul jeda tunggu (*Too many failed attempts*), dan kembali normal setelah login berhasil.
- [ ] **Profile & session management:** Buka menu user → **Profile**:
  - Ganti password sendiri → sesi di browser/device lain otomatis logout, sesi aktif tetap jalan.
  - Tes **Sign out everywhere else** → sesi lain tercabut.
  - Tes self-service **Reset TOTP** → login berikutnya wajib enroll TOTP baru.

### 1.2 Users & Anti-Lockout Guards
- [ ] Buat 3 akun: `admin2` (`admin`), `ops1` (`operator`), `view1` (`viewer`).
- [ ] **Self-protection:** Admin tidak bisa men-disable atau menurunkan role dirinya sendiri.
- [ ] **Last-admin protection:** Jika hanya tinggal 1 admin aktif, tombol/API disable & demote ditolak server.
- [ ] **Instant session revocation:** Disable `ops1` saat sedang login di browser incognito → request berikutnya dari `ops1` langsung mendapat `401` dan diarahkan ke halaman login.
- [ ] **Admin reset password & reset TOTP:** Reset password / TOTP user lain → user tersebut langsung logout dan diminta enroll ulang saat login berikutnya.

### 1.3 Sidebar & Matriks RBAC (`viewer` vs `operator` vs `admin`)
- [ ] **Sidebar `admin`:** Terbagi rapi seperti `headnode`:
  - Grup utama: `Overview`, `Hosts`, `Machines`
  - `Other dashboards` (jika diisi di Settings, tampil dengan logo masing-masing node + `↗`)
  - Label `Admin`: `Users`, `Groups`, `Access`, `Vault`, `Playbooks` (ikon berbeda dari `Audit log`), `Code`, `Audit log`, `Settings`.
  - Akses `#/secrets` lama tetap mengarah ke halaman `Vault`.
- [ ] **Sidebar `operator` & `viewer`:** Tidak melihat grup `Admin` sama sekali (`Users`, `Groups`, `Access`, `Vault`, `Playbooks`, `Code`, `Audit log`, `Settings` tersembunyi).
- [ ] **Server-side 403 enforcement (cek via DevTools console / `curl` dengan cookie):**
  - `viewer`: `POST /api/hosts/1/restart`, `POST /api/machines/1/start`, `POST /api/machines/1/snapshots`, `GET /api/groups`, `GET /api/vault`, `GET /api/audit`, `GET /api/code` → semuanya menjawab `403 Forbidden`.
  - `operator`: `GET /api/groups`, `GET /api/vault`, `POST /api/vault`, `GET /api/audit`, `GET /api/code`, `GET /api/playbooks`, `GET /api/playbooks/catalog`, `POST /api/machines`, `POST /api/machines/1/snapshots/test/rollback`, `GET /api/terraform/export`, `GET /api/ansible/export` → semuanya menjawab `403 Forbidden`.
  - `operator` **boleh**: `POST /api/hosts/1/check`, restart service, lihat logs, reboot, `POST /api/configure`, `POST /api/patch`, `POST /api/machines/1/start|stop`, `POST /api/machines/1/snapshots` (create), `POST /api/terraform/drift`, `POST /api/compliance/check`.

---

## 2. Hosts, SSH TOFU, Quick Actions & Cross-Dashboard Deep-Links

### 2.1 Enroll Host & SSH Key Safety
- [ ] **Settings → SSH Key:** Public key & perintah manual tersembunyi secara default di balik tombol **Show SSH key**; tombol Copy berfungsi di HTTPS maupun LAN HTTP.
- [ ] **Add host (Password used once):** Tambah Debian/Ubuntu VM baru dengan password + centang *Let the dashboard use sudo without a password* → dalam beberapa detik muncul *Online* lengkap dengan OS, CPU, RAM, disk, IP.
- [ ] **Idempotensi `authorized_keys`:** Hapus host (tanpa hapus key) lalu tambah ulang → `grep -c infra-node ~/.ssh/authorized_keys` di target tetap `1` (tidak duplikat).
- [ ] **Add host (Manual key):** Tambah host kedua dengan opsi *I added the key myself* → untuk user non-`root`, pastikan muncul juga perintah opsional `visudo` (`/etc/sudoers.d/infra-node-<user>`); setelah dijalankan, host tampil *Online*.
- [ ] **Host tanpa sudo:** Tambah host dengan user non-sudo (uncheck sudoers) → muncul badge `no sudo`; tombol konfigurasi/restart/reboot menjelaskan bahwa host tidak punya sudo.
- [ ] **SSH Host Key Changed (TOFU):** Regenerasi host key SSH di salah satu VM uji (`ssh-keygen -A` + restart sshd) lalu klik **Check now** → dashboard menolak koneksi dengan status *Host key changed* dan menampilkan fingerprint baru; operator tidak bisa trust, hanya **admin** yang bisa klik **Trust the new key** (tercatat di Audit log).
- [ ] **Remove host:** Hapus host uji dengan centang *Remove dashboard SSH key* → key & `/etc/sudoers.d/infra-node-*` bersih terhapus di target.

### 2.2 Health Probe & Quick Actions
- [ ] **Offline detection:** Matikan satu host uji → dalam ≤ 2 menit status berubah *Offline* dengan keterangan *last seen … ago*. Nyalakan lagi → kembali *Online*.
- [ ] **Host Details & Kebab Menu:**
  - Klik nama host di tabel atau **⋯ → Details** → tampil info sistem, pemakaian disk, IP, listening ports (`ss -tlnp`), failed services, pending updates, dan status reboot required.
  - Di menu baris `⋯`, pastikan grup lipat (`Host & Service`, `Ansible`, `Manage`) terbuka satu per satu secara rapi.
  - Di toolbar **Details**, uji tombol **Ping with Ansible**, **Ansible facts…**, dan (jika `headnode_url` diset) **Open in headnode ↗**.
- [ ] **Restart service & Service logs (operator):** Buka **⋯ → Host & Service**, pilih unit dari dropdown host (mis. `ssh` atau `nginx`) → restart sukses, logs (`journalctl`) tampil bersih.
- [ ] **Reboot (operator):** Klik **⋯ → Host & Service → Reboot…** → status berubah *Rebooting*, health check tidak membuat false alarm offline, lalu otomatis kembali *Online* setelah host naik lagi.
- [ ] **Run a command (admin-only):** Jalankan perintah mis. `uname -a` dari **⋯ → Host & Service → Run a command…** → output & exit code tampil (tanpa bug `[object HTML...]`); teks perintah tercatat persis kata per kata di **Audit log**.
- [ ] **Hosts filter & deep-links (`headnode` integration):**
  - Cari host di search bar `#/hosts?q=web` → URL sinkron, auto-refresh 15 detik tidak mengganggu saat sedang mengetik.
  - Buka `#/hosts?q=tidak-ada` → tampil tombol *Show all hosts* dan (untuk admin) *Add "tidak-ada"…*.
  - Buka `#/hosts/add?name=WebTest&address=10.0.0.50&port=2222` sebagai admin → dialog Add host terbuka dengan `name` ternormalisasi lowercase `webtest`, tidak auto-submit, dan URL bersih kembali ke `#/hosts`.

---

## 3. Groups, Variables (`Global → Group → Host`), Template Config & Idempotency

- [ ] **Group CRUD, tampilan ringkas & collision guard:**
  - Buat group `web`, masukkan 2 host (`web-1`, `web-2`) lewat ikon **Hosts in it…** → kolom `Hosts` menampilkan angka `2`, dan di menu `⋯` sub-menu **Hosts** mencantumkan `web-1` dan `web-2` (klik salah satu melompat ke `#/hosts?q=<host>`).
  - Klik nama group `web` → membuka dialog **Template Config** langsung.
  - Coba buat group bernama `all`, `ungrouped`, `web-3` (ada tanda hubung), atau sama dengan nama host yang ada → semua ditolak dengan pesan jelas.
  - Rename group & hapus group → tidak menghapus host-nya, file `group_vars/<old>.yml` ikut bersih.
- [ ] **Variables, pewarisan & enkripsi satu arah (`Global → Group → Host`):**
  - Tambah entri plain (`app_env = prod`) dan entri terenkripsi (`db_host`) di **Vault** (`#/vault`).
  - Buka **Variables…** di group `web` → bagian **Inherited** menampilkan `app_env` dan `db_host` dari `Global` (nilai secret tidak ditampilkan). Klik **Override** pada keduanya, ubah `app_env = staging` dan isi nilai secret baru untuk `db_host`, lalu simpan.
  - Buka **Variables…** di host `web-1` → bagian **Inherited** menampilkan nilai dari `group:web` (`app_env = staging`); klik **Override** pada `db_host`, simpan, lalu buka kembali dan ubah variabel lain sambil membiarkan kolom `db_host` kosong (`keep_secret`) → nilai terenkripsi lama tetap terjaga.
  - **One-way encryption guard:** Coba ubah entri terenkripsi menjadi plain (di Vault, Group, atau Host, termasuk saat meng-override variabel parent yang terenkripsi) → tombol kunci terkunci di UI dan API menolak (`400`).
  - Coba tambah var berawalan `ansible_`, `im_`, atau `secret_` (termasuk uppercase `ANSIBLE_USER`) → ditolak server (`400`).
  - Pastikan **nilai variabel dan nilai terenkripsi tidak muncul** di Audit log (hanya nama key + penanda `(encrypted)`).
- [ ] **Ansible Ping & Facts (operator):**
  - Jalankan **Ping with Ansible** ke group `web` (dari menu `⋯ → Config & Check` group) atau ke 1 host (dari **Details**) → semua host `pong` hijau.
  - Jalankan **Ansible facts…** dari **Details** pada 1 host → pencarian fact (`ipv4`, `kernel`, dll.) bekerja responsif.
- [ ] **Template Config Preview → Apply → Check again:**
  - Pasang role `base`, `nginx` (coba mode `static` dan `proxy`), dan `firewall` pada group `web` lewat **Template Config…**.
  - Pada host non-PVE biasa, pastikan bagian **Proxmox VE** (`pve_*`) tersembunyi di dialog Template Config.
  - Klik **Preview…** (`--check --diff`) → tampil daftar perubahan dalam bahasa mudah dibaca + file diff; tidak mengubah host.
  - Klik **Apply…** → live streaming log SSE + recap tabel muncul; `curl http://<web-1>` menjawab; status host menjadi *applied*.
  - Klik **Check again** → hasil menyatakan **Idempotent ✓** (`changed=0`).
  - Ubah 1 parameter role → status host otomatis berubah ke *changes waiting* tanpa perlu menjalankan Ansible.
- [ ] **SSH Hardening anti-lockout:**
  - Terapkan `ssh_hardening` pada host yang login sebagai `root` → dashboard tidak mematikan `PermitRootLogin` (dashboard tetap *Online* dan Ansible Ping tetap hijau).
  - Terapkan role `users` (buat user `deploy` + SSH key + sudo), edit host memakai user `deploy`, lalu terapkan `ssh_hardening` → login password & root mati, dashboard tetap *Online*.
- [ ] **Show commands toggle:** Nyalakan **Show commands** di **Settings → Interface** → dialog konfirmasi (`Will run`) & hasil preview/ping/plan (`Ran`) menampilkan perintah CLI asli; matikan lagi → blok perintah tersembunyi.

---

## 4. Operations at Scale: Rolling Patch, SSH Access & Vault

- [ ] **Rolling Apply & failure halt:**
  - Jalankan **Apply** dengan opsi `Rolling = 1 host at a time` pada group berisi 2+ host; buat host pertama/kedua gagal (mis. `chmod 000 /var/lib/dpkg/lock-frontend` sementara) → host yang gagal berstatus *Failed*, host sisanya berstatus *Not reached* dan **tidak disentuh**.
- [ ] **Patching Preview, Apply & Reboot one by one:**
  - Klik **Update packages… → Preview first…** pada group/host → menjalankan `apt-get -s upgrade` via SSH (read-only) dan menampilkan daftar paket yang akan di-upgrade (`paket: versi lama → baru`, atau terlipat saat >15 paket).
  - Lanjutkan **Update packages…** pada group → setelah selesai, jika ada host perlu reboot, klik **Reboot one by one…** → reboot menunggu host 1 kembali *Online* sebelum menyentuh host 2.
- [ ] **Access (SSH public keys):**
  - Tambah SSH key rekan di **Access**, grant ke group `web`, jalankan **Preview…** → **Apply…** → cek di semua host `web`, key terpasang dan bisa login SSH.
  - Klik **Revoke everywhere…** → **Apply…** → key benar-benar terhapus dari `authorized_keys` di semua host, sementara key dashboard tetap utuh.
- [ ] **Vault (`ansible-vault`):**
  - Buat entri terenkripsi `api_token` di **Vault** (`#/vault`) dan uji filter `All` / `Encrypted` → nilai hanya diketik sekali dan tidak pernah tampil lagi di UI/API.
  - Pakai `api_token` di role `nginx` (proxy token), di entri plain (`secret:api_token`), atau di playbook Builder/YAML (`{{ secret_api_token }}`).
  - Coba hapus `api_token` saat masih dipakai → ditolak (`409`) dengan pesan menunjukkan di mana entri tersebut masih digunakan.
  - Lepas pemakaiannya lalu hapus → berhasil terhapus.

---

## 5. Ansible Guided Task Builder & Portable Export (`.zip`)

### 5.1 Guided Task Builder Workflow
- [ ] **Buat playbook baru via Builder:** Buka **Playbooks → New playbook (Builder)**:
  - Tambahkan kombinasi task dari katalog 7 blok (`apt_packages`, `copy_file` dengan `notify_service: nginx`, `systemd_service`, `ufw_rule`, `docker_compose` dengan `.env`, `cron_job`, `controlled_shell`).
  - Geser urutan task dengan tombol `↑` / `↓` dan hapus 1 task → urutan di **Live YAML preview** ikut berubah real-time.
  - Uji dropdown **Insert secret…** di `copy_file` dan `docker_compose` (`.env`) → menyisipkan `{{ secret_<name> }}` di posisi kursor, dan preview YAML otomatis menambahkan `no_log: true` + `mode: "0600"` untuk `.env`.
  - Cek handler otomatis: `notify_service` otomatis menghasilkan blok `handlers:` di bagian bawah YAML.
- [ ] **Guardrails pada Task Builder:**
  - Coba isi `Target hosts` dengan `localhost` atau `127.0.0.1` → ditolak (Hard Block).
  - Coba tambah `controlled_shell` tanpa mengisi `Creates path` maupun `changed_when` → ditolak (Hard Block).
  - Coba masukkan `{{ lookup('file', '/etc/passwd') }}` atau path `../` di `copy_file` → ditolak (Hard Block).
  - Coba buka `ufw_rule` port `5432` atau `22` ke `any` → muncul **Guardrail Warning** (atau Hard Block jika policy di Settings diubah ke `block`).
  - Coba referensikan `secret:belum_ada` → preview menampilkan warning `missing_secret` dan tombol Save menolak (`400`).
- [ ] **Round-trip editing & Detach to Raw YAML:**
  - Simpan playbook Builder → badge tampil `Builder` di tabel Playbooks, lulus `--syntax-check`.
  - Klik **⋯ → Edit in Builder…** → semua blok & parameter terisi persis seperti saat disimpan.
  - Klik **Switch to raw YAML…** lalu simpan → badge berubah menjadi `YAML` dan selanjutnya dibuka di raw YAML editor.
- [ ] **Run & aksi cepat di tabel Playbooks:** Di halaman **Playbooks**, pastikan ikon mode (`Builder`/`YAML`), waktu simpan, serta tombol aksi cepat (`Run on…` & `Edit…`) bekerja; jalankan **Run on…** → pilih group/host → **Preview** (`--check --diff`) → konfirmasi warning (jika ada) → **Run** → sukses & tercatat di Audit log.

### 5.2 Halaman `Code` (`#/code`) & Portable Export (`.zip`)
- [ ] **Halaman `Code` (admin-only):** Buka **Code** di sidebar → bagian **Ansible** dan **Terraform** tampil dengan seksi lipat (*collapsible*) plus tombol **Expand all / Collapse all** dan tombol **Copy** per file.
  - Pastikan `group_vars/all.yml`, `group_vars/<group>.yml`, dan `host_vars/<host>.yml` menampilkan variabel plain beserta blok `!vault |` yang terenkripsi (tanpa pernah membocorkan plaintext).
- [ ] **Single playbook export:** Klik **⋯ → Export .zip** pada satu playbook → ekstrak zip-nya:
  - Berisi `README.md`, `ansible.cfg` (portable, tanpa path `/var/lib/infra-node`), `inventory.ini`, `playbooks/<name>.yml`, dan `group_vars/all.yml.example` (jika ada secret, hanya placeholder).
  - Uji jalankan `ansible-playbook playbooks/<name>.yml --syntax-check` dari folder hasil ekstrak di terminal lokal.
- [ ] **Full Ansible bundle export:** Di halaman **Code** klik **Export Ansible (.zip)** → ekstrak zip-nya:
  - Berisi `site.yml`, `roles/*`, `inventory.ini`, `ansible.cfg`, `playbooks/*`, `group_vars/*`, `host_vars/*`.
  - Pastikan variabel global plain ikut di `group_vars/all.yml`, sedangkan variabel terenkripsi di global/group/host teredaksi sebagai placeholder di `group_vars/all.yml.example`, `group_vars/<group>.yml.example`, dan `host_vars/<host>.yml.example` — **tidak ada** `$ANSIBLE_VAULT`, `!vault`, `vault_password`, `im_access`, atau path lokal server di seluruh isi zip.

---

## 6. Proxmox Discovery & Terraform Multi-Blueprint (LXC + QEMU VM)

### 6.1 Proxmox Connection & Discovery
- [ ] **Settings → Proxmox:** Isi endpoint `https://<pve-ip>:8006`, token ID, token secret (centang self-signed TLS jika perlu) → **Save settings** → **Test connection**.
- [ ] *Expected:* Discovery mengisi daftar **Nodes**, **Storages** (`rootdir` untuk LXC & `images` untuk VM), **Bridges**, **LXC Templates** (`vztmpl`), **VM Templates** (`qemu` template), dan **Cloud Images** (`import`/`iso`).
- [ ] **Keamanan ganti endpoint:** Ubah endpoint Proxmox tanpa mengisi ulang token secret → ditolak (mencegah token lama terkirim ke endpoint asing).

### 6.2 Blueprint 1 — Proxmox LXC Container
- [ ] **Create machine → Proxmox LXC Container:** Pilih preset (mis. Small/Medium atau *Web App Node*), IP static (atau DHCP), group `web`, centang *Configure it after creation*.
- [ ] **Review changes…** → tampil ringkasan jelas (*1 container will be created*) + status Guardrails → klik **Apply** dalam < 15 menit.
- [ ] *Expected:* Container dibuat di Proxmox, SSH key dashboard otomatis terpasang, muncul otomatis di **Hosts** sebagai *Online* (kolom address terkunci karena dimiliki machine), masuk group `web`, dan template config otomatis diterapkan.
- [ ] **Start / Stop (operator):** Stop lalu Start container dari menu baris `Machines` → status real-time sinkron.

### 6.3 Blueprint 2 — Proxmox QEMU VM (Clone Template & Cloud Image)
- [ ] **VM via Clone VM Template:** Buat machine baru → pilih **Proxmox QEMU VM (Cloud-Init)** → sumber **Clone VM Template**, pilih template cloud-init, storage `images`, isi `SSH user` (mis. `ubuntu` atau `debian`), opsional VLAN tag & DNS, centang *Configure it after creation*.
- [ ] **Review & Apply:** Pastikan plan hanya membuat `proxmox_virtual_environment_vm.vm["..."]` **tanpa menyentuh atau mengubah** container LXC yang sudah ada (zero state migration!).
- [ ] *Expected:* VM naik, IP terbaca (static atau via QEMU Guest Agent), otomatis terdaftar di **Hosts** menggunakan `ssh_user` yang dipilih (bukan `root`), status *Online*, dan template config Ansible sukses berjalan.
- [ ] **VM via Cloud Image:** Buat 1 VM uji lagi menggunakan sumber **Cloud Image** (`.qcow2`/`.img`) → Review → Apply → *Online* di **Hosts**.
- [ ] **Preset Stack:** Uji pilih preset stack (*Web App Node* / *Database / State Node*) → nilai default CPU/RAM/disk & group terisi rapi dan tetap bisa disesuaikan sebelum submit.

### 6.4 Resize, Plan Expiry & Standalone Terraform Export (`.zip`)
- [ ] **Resize in-place:** Naikkan RAM/CPU salah satu LXC & VM → Review menyatakan *changed in place* → Apply sukses tanpa recreate.
- [ ] **Plan expiry & mutation invalidation:** Buat plan Review, lalu ubah ukuran machine lain sebelum Apply → Apply plan lama harus ditolak (*machines changed since this plan was made*).
- [ ] **Export Terraform `.zip`:**
  - Klik **Code → Export Terraform (.zip)** (seluruh fleet) dan **Machines → ⋯ → Export .zip** (1 mesin).
  - Ekstrak zip → berisi `README.md`, `versions.tf`, `provider.tf`, `variables.tf`, `main.tf`, `outputs.tf`, `terraform.tfvars.example`.
  - Pastikan **tidak ada** `proxmox_token_secret`, `terraform.tfstate`, private key, atau path lokal server.
  - Uji `terraform init -backend=false && terraform validate` di folder ekstrak → valid!

---

## 7. Terraform Drift, Rebuild, Adopt & State Backups

- [ ] **Out-of-band Drift Detection (`-refresh-only`):**
  - Ubah RAM 1 container/VM langsung dari Proxmox Web GUI.
  - Klik **Check drift** di `Machines` (sebagai operator atau admin) → drift terdeteksi dengan kalimat jelas (*memory 1024 → 2048*).
  - **Skenario A (Put it back):** Klik **Put it back…** → Review & Apply → RAM di Proxmox kembali ke nilai dashboard.
  - **Skenario B (Accept):** Ubah lagi di Proxmox GUI → Check drift → klik **Accept** → nilai di SQLite & state diperbarui tanpa mengubah Proxmox, drift hilang.
- [ ] **Rebuild (`-replace`):**
  - Klik **⋯ → Rebuild…** pada machine uji → Review menampilkan peringatan destruktif (`replace`) + checkbox konfirmasi guardrail → Apply.
  - *Expected:* Machine dibuat ulang dengan nama & IP sama, SSH host key baru otomatis di-trust (tercatat di Audit log), dan template config diterapkan ulang.
- [ ] **Adopt unmanaged machine:**
  - Buat 1 container/VM manual di Proxmox GUI.
  - Buka **Machines → ⋯ → Adopt…** → masukkan spesifikasi yang sedikit berbeda dulu → pastikan Adopt **menolak** dan menampilkan daftar ketidakcocokan (*must show no changes*).
  - Samakan spesifikasi hingga Preview menunjukkan **no changes** → Apply Adopt → machine masuk ke daftar `Machines` dan `Hosts` tanpa recreate!
- [ ] **State backups & Restore preview:**
  - Setelah ≥ 2 kali Apply, buka **Machines → ⋯ → State backups…** → daftar backup muncul.
  - Klik **Preview restore…** pada 1 backup → menampilkan plan yang akan terjadi **tanpa** mengubah live state.
  - Uji **Restore** di environment lab → live state lama dibackup dulu sebelum ditimpa, tercatat di Audit log.
- [ ] **Remove machine:** Hapus machine uji via **⋯ → Remove…** → Review hanya menghancurkan 1 machine itu saja → Apply → machine hilang dari Proxmox dan host-nya ikut dihapus dari `Hosts`.

---

## 8. Proxmox Snapshots & Pre-Change Snapshot Gate

### 8.1 Manual Snapshots (LXC & VM)
- [ ] **Take snapshot (operator & admin):** Pada 1 LXC dan 1 QEMU VM (dengan storage yang mendukung snapshot seperti `local-lvm` thin / ZFS), buka **Machines → ⋯ → Snapshots…** → buat snapshot manual `before-test` (pada VM, uji opsi *Include RAM* / `vmstate`).
- [ ] *Expected:* Snapshot muncul di daftar dengan timestamp, deskripsi, badge `Manual`, dan status RAM.
- [ ] **Rollback test (admin-only):**
  - SSH ke guest uji lalu buat file penanda `/tmp/after-snap.txt` atau ubah config.
  - Buka **Snapshots…** → klik **Rollback…** pada `before-test` → konfirmasi dialog destruktif.
  - Cek kembali di guest → file `/tmp/after-snap.txt` hilang / state kembali ke titik snapshot.
- [ ] **Delete snapshot (admin-only):** Hapus snapshot uji → hilang dari daftar dan tercatat di Audit log.
- [ ] **Storage tidak mendukung snapshot (negative test):** Coba buat snapshot pada guest di storage non-thin LVM / raw `dir` → tampil pesan error bahasa manusia yang jelas (bukan stacktrace/JSON mentah).

### 8.2 Automatic Pre-Change Snapshot Gate & Retention
- [ ] **Settings → Snapshots:** Uji 3 mode policy `snapshot.auto_before_risky`:
  - `off`: checkbox snapshot tidak aktif default.
  - `opt_in`: checkbox *Take Proxmox snapshot first* tampil di dialog Apply/Patch/Playbook/Resize dan bisa dicentang/lepas.
  - `required`: checkbox terkunci wajib aktif sebelum perubahan berisiko pada host/machine Proxmox.
- [ ] **Pre-change snapshot sebelum Ansible Apply / Patch / Playbook Run:**
  - Jalankan **Apply** atau **Update packages…** pada host yang terhubung ke Proxmox dengan *Take Proxmox snapshot first* aktif.
  - Cek di **Machines → ⋯ → Snapshots…** → muncul snapshot `im-pre-...` dengan badge `Auto` dibuat **sebelum** Ansible jalan, dan tercatat di Audit log.
- [ ] **Pre-change snapshot sebelum Terraform in-place Resize:**
  - Resize RAM/CPU pada machine → di Review dialog centang *Take Proxmox snapshot first* → Apply → snapshot `im-pre-...` terbentuk sebelum `terraform apply`.
- [ ] **Peringatan pada Terraform `replace` / `destroy`:**
  - Di Review dialog saat ada `replace` atau `destroy`, pastikan muncul catatan jelas bahwa snapshot Proxmox **tidak bertahan** saat guest dihancurkan (mengarahkan ke `vzdump` backup).
- [ ] **Retention pruning (`snapshot.max_auto`):**
  - Set `snapshot.max_auto = 2`, biarkan ada 1 snapshot manual `keep-me`, lalu jalankan 3 kali operasi auto-snapshot → pastikan hanya tersisa 2 snapshot `im-pre-*` terbaru, sedangkan snapshot manual `keep-me` **tidak pernah terhapus**.
- [ ] **Fail-safe abort:**
  - Simulasikan snapshot gagal (mis. storage tidak support snapshot atau token sementara tanpa izin snapshot) saat *Take Proxmox snapshot first* aktif → operasi Ansible/Terraform **harus batal** dan tidak menyentuh host/machine sama sekali.

---

## 9. Proxmox VE Itself as a Configuration Target

### 9.1 Enroll & Deteksi Hypervisor
- [ ] **Shortcut dari Settings:** Buka **Settings → Proxmox** → klik **Enroll Proxmox node as Host…** → dialog Add host terbuka dengan alamat IP Proxmox terisi otomatis.
- [ ] **Deteksi otomatis `pve_version`:** Setelah node Proxmox berhasil ditambahkan ke **Hosts**, pastikan muncul badge `Proxmox VE <versi>` di tabel Hosts.
- [ ] **Host-type Guardrails (WAJIB tes negatif):**
  - Coba pasang role `pve_templates` atau `pve_backup` pada **guest VM/LXC biasa** (bukan PVE) → **ditolak** oleh guardrail server!
  - Coba pasang role guest `firewall` (`ufw`) atau `docker` pada **host Proxmox VE** → muncul **Guardrail Warning / Block** yang memperingatkan bentrok dengan `pve-firewall` / hypervisor.
  - Pastikan `ssh_hardening` pada Proxmox node yang login sebagai `root` tidak mematikan `PermitRootLogin`.

### 9.2 Uji 6 Embedded Proxmox Roles (`Preview` → `Apply` → `Check again`)
- [ ] **`pve_repo`:** Uji konfigurasi repo `no-subscription` → Preview menunjukkan diff `.sources` yang bersih → Apply → Check again *Idempotent ✓*.
- [ ] **`pve_templates`:** Pilih 1 LXC template (mis. Debian 12) dan/atau 1 cloud image (dengan SHA-256) → Preview → Apply → Check again *Idempotent ✓* → klik **Refresh discovery** di Settings/notifikasi → template/cloud image baru **langsung muncul** di dropdown **Machines → Create machine**!
- [ ] **`pve_storage`:** Tambah 1 storage uji (mis. `dir` atau `nfs`/`cifs` memakai `secret:<name>`) → pastikan task kredensial punya `no_log: true`, Apply → Check again *Idempotent ✓*. Hapus dari daftar di template config → pastikan storage eksisting di Proxmox **tidak otomatis dihapus** (non-destruktif).
- [ ] **`pve_network`:**
  - **Negative test anti-lockout:** Coba definisikan `vmbr0` (atau bridge manajemen SSH aktif) di `pve_network` → **ditolak keras** oleh guardrail server!
  - **Positive test:** Tambah bridge sekunder `vmbr1` (mis. `bridge-vlan-aware: yes`) → `ifquery --check` lulus, Apply → `vmbr1` muncul di Proxmox & Discovery → Check again *Idempotent ✓*.
- [ ] **`pve_backup`:** Konfigurasi jadwal `vzdump` (`zstd`, `snapshot`, retensi `keep-last`/`keep-daily`) → Apply → cek di Proxmox GUI (*Datacenter → Backup*) job muncul rapi → Check again *Idempotent ✓*.
- [ ] **`pve_access`:** Konfigurasi role least-privilege + API user + ACL via `pveum` → Apply → cek di Proxmox GUI (*Datacenter → Permissions*) → pastikan **tidak ada** token secret yang muncul di log, Audit log, atau halaman **Code**.

---

## 10. Guardrails Engine, Policy Knobs & Topology Preview

- [ ] **Settings → Guardrails:**
  - Set `Max CPU cores = 2`, `Max memory = 2048 MB`, `Max disk = 16 GB`.
  - Coba buat atau resize machine dengan `4 CPU` atau `4096 MB` → **diblokir** oleh Guardrails sebelum/saat Review.
  - Ubah `Public sensitive port policy` dari `warn` ke `block`:
    - Saat `warn`: `ufw_rule` port `5432` ke `any` masih bisa dijalankan setelah admin mencentang konfirmasi eksplisit (`acknowledged_warnings` tercatat di Audit log).
    - Saat `block`: ditolak keras dan tidak bisa di-bypass walau dicentang.
- [ ] **Acknowledgement Audit Trail:** Lakukan 1 aksi ber-warning (mis. Terraform `replace`, playbook `controlled_shell`, atau port sensitif mode `warn`) → cek **Audit log** → daftar warning yang dikonfirmasi tercatat jelas beserta username admin & IP.
- [ ] **Read-only Topology Preview:**
  - Buka **Machines → Topology** (bisa dilihat `viewer`, `operator`, dan `admin`).
  - *Expected:* Menampilkan relasi lengkap **Proxmox VE Host (beserta `pve_*` roles) → Proxmox Node → Machines (LXC & VM) → Groups → Guest Roles** secara akurat dan langsung ter-update setelah perubahan.

---

## 11. Compliance Scheduler, Overview & Audit Log

- [ ] **Overview (admin vs non-admin):**
  - Admin melihat: Hosts online, config failing, config drifted, Proxmox drifted, pending updates/reboots, Next step card, status scheduler (last/next run), dan ringkasan **Recent activity**.
  - `operator` & `viewer` melihat ringkasan fleet, **tanpa** ringkasan Audit activity.
- [ ] **Compliance check (Ansible drift):**
  - Edit manual `/etc/nginx/sites-enabled/<site>` di salah satu host `web`.
  - Jalankan **Compliance check** (atau tunggu jadwal harian di **Settings → Schedule**) → host bertanda *drifted from its template config* lengkap dengan diff di Overview & Hosts.
  - Klik **Fix** → host kembali compliant.
- [ ] **Settings → Schedule:** Ubah jam nightly compliance check → simpan → *Next run* di Overview berubah sesuai jadwal baru.
- [ ] **Audit log (`#/audit`):**
  - Cek bahwa seluruh aksi (login berhasil/gagal, RBAC 403 refusal, host ops, group/template config/vars, vault set/delete, playbook save/run/export, machine create/resize/rebuild/adopt/remove/export, snapshot create/auto/rollback/delete, guardrail settings) muncul dengan label manusia yang jelas (bukan raw key) dan paging **Load more** bekerja.

---

## 12. Security Invariants, Concurrency & UX Polish

### 12.1 Zero Secret Leakage Audit (Jalankan di VPS setelah seluruh test di atas!)
- [ ] Grep seluruh direktori data untuk password host enrollment, nilai secret vault, dan Proxmox token secret:
  ```sh
  sudo grep -r 'PASSWORD_HOST_UJI' /var/lib/infra-node
  sudo grep -r 'NILAI_SECRET_VAULT_UJI' /var/lib/infra-node
  sudo grep -r 'TOKEN_SECRET_PROXMOX' /var/lib/infra-node/infra-node.db /var/lib/infra-node/terraform /var/lib/infra-node/ansible
  ```
  *Expected:* **Semua perintah di atas menghasilkan 0 baris** (Proxmox token secret hanya boleh ada di `/var/lib/infra-node/secrets/proxmox.tfvars.json` dengan mode `0600`).
- [ ] Cek CSP & security headers (`curl -I https://infra.example.com/`):
  - `Content-Security-Policy` aktif tanpa `unsafe-inline` / `unsafe-eval`.
  - `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `frame-ancestors 'none'`.
  - Semua `/api/*` mengirim `Cache-Control: no-store`.
- [ ] Cek XSS safety: Buat group/deskripsi playbook/deskripsi snapshot dengan teks `<img src=x onerror=alert(1)>` → tampil sebagai teks biasa di tabel, dialog, dan Audit log (tidak pernah dieksekusi).

### 12.2 Concurrency & Lock Safety
- [ ] **Single Ansible lock:** Jalankan Apply di tab 1, lalu segera klik Ping/Apply/Save Playbook di tab 2 → tab 2 mendapat `409 Conflict` dengan pesan rapi (*Another Ansible run is going*), tidak korup file.
- [ ] **Single Terraform lock:** Jalankan Plan/Apply/Drift di tab 1, lalu klik Drift/Plan di tab 2 → tab 2 mendapat `409 Conflict` (*Another Terraform job is running*).

### 12.3 UX & Browser Comfort Check
- [ ] **Light & Dark mode:** Cek seluruh halaman & dialog baru (`Task Builder`, `Create machine`, `Snapshots`, `Topology`, `Code`, `Vault`, `Variables`, `Settings → Guardrails/Snapshots`) di tema terang dan gelap — kontras teks, border warning/ok, dan blok kode tetap nyaman dibaca.
- [ ] **Mobile / Narrow viewport (~900px ke bawah):** Sidebar, tabel (`.col-hide`), dan dialog lebar (`wide: true`) tetap bisa di-scroll rapi tanpa elemen terpotong.
- [ ] **Browser Console bersih:** Tidak ada uncaught JS error, 404 asset, atau CSP violation di DevTools Console sepanjang pengujian.
