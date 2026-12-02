"""Walk through product screens with screenshots populated by demo data."""

from dataclasses import dataclass
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QPixmap, QResizeEvent
from PySide6.QtWidgets import (
    QDialog, QHBoxLayout, QLabel, QListWidget, QPushButton, QSizePolicy, QVBoxLayout, QWidget,
)

from app.widgets.components import label, panel

SCREENSHOTS = Path(__file__).parents[1] / "resources" / "tour"


@dataclass(frozen=True)
class TourStep:
    image: str
    title: str
    details: tuple[str, ...]


STEPS = (
    TourStep("dashboard", "Dashboard", (
        "Toplam taramaları, açık portları ve bulguları özet kartlarında incele.",
        "Risk dağılımını ve son taramaları gör. Bir kaydı aç veya Yeni Tarama Başlat düğmesini kullan.",
    )),
    TourStep("scan", "Yeni Tarama", (
        "Tek hedefin IP adresini veya hostname’ini gir. Port alanı boşsa en yaygın 100 TCP portu, doluysa seçilen tek port kullanılır.",
        "Temel Tarama, Servis Tespiti veya Güvenlik Analizi profilini seç. Yetkini onaylayıp taramayı başlat.",
        "Hedefi Doğrula ile giriş biçimini kontrol et. Durum panelinden Nmap’in kullanılabilirliğini gör.",
    )),
    TourStep("progress", "Tarama İlerlemesi", (
        "Tarama aşamasını, süreyi ve Nmap günlüklerini izle.",
        "İptal düğmesi çalışan taramayı durdurur. Tamamlanan tarama sonuç ekranına geçer.",
    )),
    TourStep("results", "Tarama Sonuçları", (
        "Açık, kapalı ve filtreli portları karşılaştır. Servise göre filtrele ve port numarasına göre sırala.",
        "Servis, ürün, sürüm ve tespit yöntemini incele. Portları ve bulguları ayrı CSV dosyalarına aktar.",
    )),
    TourStep("evidence", "Kapsam ve Kanıt", (
        "Taranan kapsamı, raporlanan port sayısını ve uygulanan kontrolleri gör.",
        "Servis yanıtıyla tanınanları, port numarasından tahmin edilenleri ve yöntemi bilinmeyenleri incele.",
    )),
    TourStep("history", "Tarama Geçmişi", (
        "SQLite’a kaydedilen taramaları hedef, tarih, profil ve kapsamla birlikte tekrar aç.",
        "Raporu önizle, iki taramayı karşılaştır veya silmek istediğin kaydı seç.",
    )),
    TourStep("comparison", "Tarama Karşılaştırması", (
        "Aynı hedef, profil ve kapsamdaki iki taramada port ve servis değişikliklerini yan yana gör.",
        "Güvenlik Analizi kayıtlarında yeni, devam eden ve son taramada gözlenmeyen bulguları incele. Karşılaştırmayı PDF olarak kaydet.",
    )),
    TourStep("findings", "Güvenlik Bulguları", (
        "Bulguları hedefe, riske ve inceleme durumuna göre filtrele. Kanıtı ve çözüm önerisini oku.",
        "İncelenecek, Doğrulandı veya Giderildi durumunu seç ve inceleme notunu kaydet.",
        "Daha yeni bir kayıt ekledikten sonra Yeni Taramayla Doğrula ile aynı IP ve porta ait kanıtı bulguya ekle.",
    )),
    TourStep("reports", "Raporlar", (
        "Bir tarama kaydını seçip HTML raporunu uygulama içinde önizle.",
        "Hedef, kapsam, risk, bulgu ve inceleme notlarını içeren raporu HTML veya PDF olarak kaydet.",
    )),
    TourStep("preview", "Rapor Önizleme", (
        "Raporun kapsamını, port tablosunu, kanıtlarını ve inceleme notlarını dışa aktarmadan önce kontrol et.",
        "Önizleme ekranındaki düğmelerle aynı kaydı HTML veya PDF olarak kaydet.",
    )),
    TourStep("devices", "Cihaz Envanteri", (
        "Etkin bağdaştırıcıdan yerel IPv4 adresini ve bağlı ağı gör. IP adresini panoya kopyala.",
        "Yetkili yerel IPv4 aralığında cihaz keşfi başlat. Veri varsa hostname, MAC, üretici ve işletim sistemi ipucunu incele.",
        "Seçilen cihazı tara, geçmişini aç veya Etiket ve Beklenen Portlar ile port referansını belirle.",
        "Bilinen Cihazları Kaydet düğmesiyle sonraki keşiflerde fark edilecek cihazlar için referans oluştur.",
    )),
    TourStep("device-history", "Cihaz Geçmişi", (
        "Seçilen IP adresinin son taramasını, açık port ve bulgu sayılarını gör.",
        "Bir taramayı aç veya cihazın uyumlu iki kaydını karşılaştır.",
    )),
    TourStep("topology", "Ağ Topolojisi", (
        "Kayıtlı cihazları yerel ağ ve varsa ağ geçidi etrafında görüntüle. Cihaz etiketleri envanterden gelir.",
        "Haritadaki bir cihazı seçerek tarama geçmişini veya yalnızca o cihazın güvenlik bulgularını aç.",
    )),
    TourStep("lab", "Örnek Laboratuvar", (
        "Giriş ekranından veya Ayarlar’dan çevrimdışı laboratuvarı aç. Ayrı bir çalışma alanında örnek keşif ve tarama yap.",
        "Örnek değişikliği uygulayıp keşif ve taramayı tekrarla. Yeni cihazı, beklenmeyen portu ve düzeltme kanıtını incele.",
    )),
    TourStep("settings", "Ayarlar", (
        "İşletim sistemi, Python, Qt ve uygulama sürümünü incele. Veritabanı ile rapor klasörünü bul.",
        "Kurulu Nmap dosyasını seçip sürümünü doğrula veya Nmap’i PATH üzerinden kullan.",
        "Giriş Bilgilerini Değiştir düğmesiyle yerel kullanıcı adını ve şifreni güncelle.",
    )),
)


class _Screenshot(QLabel):
    def __init__(self) -> None:
        super().__init__()
        self._source = QPixmap()
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Expanding)
        self.setMinimumHeight(190)

    def load(self, step: TourStep) -> None:
        self.setAccessibleName(step.title + " ekran görüntüsü")
        self._source = QPixmap(str(SCREENSHOTS / (step.image + ".png")))
        if self._source.isNull():
            self.setText("Ekran önizlemesi yüklenemedi.")
        else:
            self._scale()

    def resizeEvent(self, event: QResizeEvent) -> None:
        super().resizeEvent(event)
        if not self._source.isNull():
            self._scale()

    def _scale(self) -> None:
        self.setPixmap(self._source.scaled(
            self.size(), Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation,
        ))


class TourDialog(QDialog):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Uygulama Tanıtımı")
        self.resize(1100, 680)
        self.setMinimumSize(800, 560)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(18, 16, 18, 16)
        outer.setSpacing(10)
        outer.addWidget(label("Uygulama Tanıtımı", "pageTitle"))
        outer.addWidget(label("Örnek verilerle ekran turu", "muted"))

        middle = QHBoxLayout()
        outer.addLayout(middle, 1)
        self._navigation = QListWidget()
        self._navigation.setObjectName("tourNavigation")
        self._navigation.setAccessibleName("Tanıtım adımları")
        self._navigation.setFixedWidth(195)
        self._navigation.addItems([step.title for step in STEPS])
        middle.addWidget(self._navigation)

        preview, content = panel()
        self._heading = label("", "sectionTitle")
        content.addWidget(self._heading)
        self._screenshot = _Screenshot()
        content.addWidget(self._screenshot, 1)
        self._details = label("", "metricLabel", wrap=True)
        self._details.setObjectName("tourDetails")
        content.addWidget(self._details)
        middle.addWidget(preview, 1)

        actions = QHBoxLayout()
        self._step = label("", "small")
        actions.addWidget(self._step)
        actions.addStretch()
        self._back = QPushButton("Geri")
        self._back.setObjectName("secondary")
        self._back.clicked.connect(lambda: self._navigation.setCurrentRow(self._navigation.currentRow() - 1))
        actions.addWidget(self._back)
        self._next = QPushButton("İleri")
        self._next.setObjectName("primary")
        self._next.setDefault(True)
        self._next.clicked.connect(self._go_next)
        actions.addWidget(self._next)
        close = QPushButton("Kapat")
        close.setObjectName("secondary")
        close.clicked.connect(self.reject)
        actions.addWidget(close)
        outer.addLayout(actions)

        self._navigation.currentRowChanged.connect(self._display_step)
        self._navigation.setCurrentRow(0)

    def _display_step(self, index: int) -> None:
        if not 0 <= index < len(STEPS):
            return
        step = STEPS[index]
        self._heading.setText(step.title)
        self._screenshot.load(step)
        self._details.setText("\n".join("• " + item for item in step.details))
        self._step.setText(f"{index + 1} / {len(STEPS)}")
        self._back.setEnabled(index > 0)
        self._next.setText("Bitir" if index == len(STEPS) - 1 else "İleri")

    def _go_next(self) -> None:
        index = self._navigation.currentRow()
        if index == len(STEPS) - 1:
            self.accept()
        else:
            self._navigation.setCurrentRow(index + 1)
