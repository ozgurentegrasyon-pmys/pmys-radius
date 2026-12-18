# PMYS RADIUS

PMYS Ağ Erişim Kontrolü modülünün FreeRADIUS hizmetidir. İstemci sertifikasını AEKS kayıtlarıyla doğrular ve cihazın rolüne göre VLAN ataması yapar.

[PMYS 0.1.8](https://github.com/ozgurentegrasyon-pmys/pmys/tree/v0.1.8) · [Docker Hub](https://hub.docker.com/r/cserma/pmys-radius/tags?name=0.1.8)

## Derleme

```sh
docker build -t pmys-radius .
```

İmaj Linux/amd64 içindir. Çalışırken AEKS PostgreSQL veritabanına ve `PMYS_INTERNAL_TOKEN` değerine ihtiyaç duyar. PMYS, veritabanı parolasını `POSTGRES_PASSWORD` ile iletir. Sertifikalar ve hizmet durumu `/radius-certs` ile `/var/lib/pmys-radius` birimlerinde saklanır. Ağ ve veritabanı bağlantılarını ana proje yapılandırır. [PMYS kurulumu](https://github.com/ozgurentegrasyon-pmys/pmys)

Kod GNU Genel Kamu Lisansı’nın 3. sürümüyle dağıtılır. [Lisans](LICENSE)
