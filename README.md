# PMYS RADIUS

PMYS Ağ Erişim Kontrolü modülünün FreeRADIUS hizmetidir. İstemci sertifikasını AEKS kayıtlarıyla doğrular ve cihazın rolüne göre VLAN ataması yapar.

## Derleme

```sh
docker build -t pmys-radius .
```

İmaj Linux/amd64 içindir. Çalışırken AEKS PostgreSQL veritabanına ve `PMYS_INTERNAL_TOKEN` değerine ihtiyaç duyar. PMYS, veritabanı parolasını `POSTGRES_PASSWORD` ile iletir. Sertifikalar ve hizmet durumu `/radius-certs` ile `/var/lib/pmys-radius` birimlerinde saklanır. Ağ ve veritabanı bağlantılarını ana proje yapılandırır. [PMYS kurulumu](https://github.com/ozgurentegrasyon-pmys/pmys)

Kod GNU Genel Kamu Lisansı’nın 3. sürümüyle dağıtılır. [Lisans](LICENSE)
