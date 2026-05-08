# LAB 19 - SNAKE
## Résolution détaillée étape par étape (PwnSec CTF 2024 Mobile Hard)

---

## 1. INTRODUCTION

Ce laboratoire avait pour objectif de résoudre un challenge Android "Hard" où plusieurs mécanismes de protection anti-reverse sont implémentés. À travers cette démarche, j'ai pu :

- Comprendre les mécanismes de détection (root, émulateur, Frida)
- Patcher statiquement l'APK au niveau **Smali**
- Exploiter une vulnérabilité de désérialisation **SnakeYAML (CVE-2022-1471)**
- Utiliser un **Intent ADB** pour déclencher le comportement souhaité
- Récupérer le flag via **logcat**

---

## 2. NIVEAU ET TECHNIQUES

| Élément | Description |
|---------|-------------|
| **Niveau** | Hard |
| **Techniques principales** | Analyse statique (Jadx + apktool), patch Smali, exploitation SnakeYAML (CVE-2022-1471), Intent via ADB, logcat |
| **Package principal** | com.pwnsec.snake |
| **Librairie native** | libsnake.so |
| **Version vulnérable** | SnakeYAML 1.33 |

---

## 3. PRÉPARATION DE L'ENVIRONNEMENT

### 3.1 Configuration matérielle et logicielle

| Élément | Spécification |
|---------|---------------|
| **Machine hôte** | Mac Apple Silicon M2 (ARM-64 Native) |
| **Système d'exploitation** | macOS (terminal zsh) |
| **Outil d'analyse** | Jadx-GUI, apktool |
| **Signature APK** | apksigner |
| **Appareil cible** | Émulateur Android AVD – API 28 (Android 9) |
| **Outil de connexion** | ADB (Android Platform Tools) |

### 3.2 Installation des outils

```bash
# Jadx-GUI (téléchargement depuis GitHub)
# https://github.com/skylot/jadx/releases

# apktool via Homebrew
brew install apktool

# apksigner via Android SDK
# Inclus dans build-tools
```

### 3.3 Installation de l'APK original

```bash
# Installation sur l'émulateur
adb install snake.apk

# Résultat :
# Performing Streamed Install
# Success
```

**Comportement observé :** L'application se ferme immédiatement après le lancement si elle détecte root, émulateur ou Frida. Un patching est donc obligatoire.

---

## 4. ANALYSE STATIQUE APPROFONDIE AVEC JADX

### 4.1 Ouverture de l'APK

```bash
jadx-gui snake.apk
```

### 4.2 Structure de l'application

**Arborescence dans Jadx :**
```
com.pwnsec.snake
├── MainActivity
├── BigBoss
├── RootDetection
├── EmulatorDetection
├── FridaDetection
└── ... (autres classes)
```

### 4.3 Analyse de MainActivity

Dans `MainActivity.onCreate()` ou une méthode appelée au démarrage :

```java
public void onCreate(Bundle savedInstanceState) {
    super.onCreate(savedInstanceState);
    
    // Vérification des extras de l'Intent
    Intent intent = getIntent();
    String snakeExtra = intent.getStringExtra("SNAKE");
    
    if (snakeExtra != null && snakeExtra.equals("BigBoss")) {
        // Mode spécial : lecture du fichier YAML
        File yamlFile = new File(Environment.getExternalStorageDirectory(), 
                                  "Snake/Skull_Face.yml");
        if (yamlFile.exists()) {
            // Parsing YAML avec SnakeYAML
            Yaml yaml = new Yaml();
            Object obj = yaml.load(new FileInputStream(yamlFile));
            // Désérialisation -> instanciation de BigBoss si payload valide
        }
    } else {
        // Mode normal : vérifications de sécurité
        if (checkRoot() || checkEmulator() || checkFrida()) {
            System.exit(0);
        }
        // Suite normale de l'application...
    }
}
```

### 4.4 Analyse de la classe BigBoss

```java
package com.pwnsec.snake;

public class BigBoss {
    
    static {
        System.loadLibrary("snake");
    }
    
    public BigBoss(String input) {
        if (input != null && input.equals("Snaaaaaaaaaaaaaake")) {
            stringFromJNI();
        }
    }
    
    public native void stringFromJNI();
}
```

**Observations clés :**
- La classe `BigBoss` n'est **jamais utilisée** dans le flux normal
- Elle charge une librairie native `libsnake.so`
- Le constructeur attend une chaîne exacte : `"Snaaaaaaaaaaaaaake"`
- La fonction native `stringFromJNI()` génère le flag et l'affiche dans les logs

### 4.5 Protections observées

| Protection | Méthode de détection |
|------------|---------------------|
| **Root** | Build.TAGS (test-keys), présence de su, Superuser.apk, etc. |
| **Émulateur** | ro.hardware, ro.product.model, ro.kernel.qemu, etc. |
| **Frida** | Scan des ports 27042, recherche de strings "frida" en mémoire |

---

## 5. PATCH SMALI POUR BYPASSER LES DÉTECTIONS

### 5.1 Décompilation avec apktool

```bash
# Décompilation de l'APK
apktool d snake.apk -o snake_smali

# Navigation dans les fichiers Smali
cd snake_smali/smali/com/pwnsec/snake/
```

**Structure des fichiers Smali :**
```
snake_smali/smali/com/pwnsec/snake/
├── MainActivity.smali
├── BigBoss.smali
├── RootDetection.smali
├── EmulatorDetection.smali
└── FridaDetection.smali
```

### 5.2 Patch de la détection Root

**Recherche dans RootDetection.smali :**

Chercher les méthodes qui retournent un booléen (vrai si root détecté).

**Avant patch (exemple) :**
```smali
.method public static isRooted()Z
    .locals 2

    const-string v0, "test-keys"
    sget-object v1, Landroid/os/Build;->TAGS:Ljava/lang/String;
    invoke-virtual {v0, v1}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z

    move-result v0
    if-eqz v0, :cond_root
    # ... autres vérifications ...

    :cond_root
    const/4 v0, 0x1
    return v0
.end method
```

**Après patch (forcer le retour à false) :**
```smali
.method public static isRooted()Z
    .locals 2

    # Forcer le retour à false (0)
    const/4 v0, 0x0
    return v0
.end method
```

### 5.3 Patch de la détection d'émulateur

**Dans EmulatorDetection.smali :**

Même approche : forcer le retour à `false`.

```smali
.method public static isEmulator()Z
    .locals 2

    # Forcer le retour à false
    const/4 v0, 0x0
    return v0
.end method
```

### 5.4 Patch de la détection Frida

**Dans FridaDetection.smali :**

```smali
.method public static isFridaDetected()Z
    .locals 2

    # Forcer le retour à false
    const/4 v0, 0x0
    return v0
.end method
```

### 5.5 Modification du flux principal dans MainActivity

**Avant patch :**
```smali
    # Appel des vérifications
    invoke-static {}, Lcom/pwnsec/snake/RootDetection;->isRooted()Z
    move-result v0
    if-eqz v0, :cond_exit

    invoke-static {}, Lcom/pwnsec/snake/EmulatorDetection;->isEmulator()Z
    move-result v0
    if-eqz v0, :cond_exit

    invoke-static {}, Lcom/pwnsec/snake/FridaDetection;->isFridaDetected()Z
    move-result v0
    if-eqz v0, :cond_exit

    # Suite normale
    goto :cond_normal

    :cond_exit
    invoke-virtual {p0}, Lcom/pwnsec/snake/MainActivity;->finish()V
    return-void

    :cond_normal
    # ...
```

**Après patch (commenter les vérifications) :**
```smali
    # Vérifications désactivées
    const/4 v0, 0x0

    goto :cond_normal
```

### 5.6 Recompilation et signature

```bash
# Recompilation de l'APK
apktool b snake_smali -o snake_patched.apk

# Signature de l'APK (nécessaire pour l'installation)
apksigner sign --ks ~/.android/debug.keystore snake_patched.apk

# Installation de la version patchée
adb install -r snake_patched.apk
```

**Accorder les permissions :**
```bash
adb shell pm grant com.pwnsec.snake android.permission.READ_EXTERNAL_STORAGE
adb shell pm grant com.pwnsec.snake android.permission.WRITE_EXTERNAL_STORAGE
```

---

## 6. CRÉATION DU PAYLOAD YAML (CVE-2022-1471)

### 6.1 Vulnérabilité SnakeYAML

**CVE-2022-1471 :** Désérialisation non sécurisée dans SnakeYAML < 2.0
- Permet d'instancier arbitrairement des classes Java
- Le tag `!!` force la désérialisation d'une classe spécifique

### 6.2 Création du dossier et du fichier YAML

```bash
# Création du dossier sur le stockage externe
adb shell mkdir -p /sdcard/Snake

# Création du fichier Skull_Face.yml avec le payload
echo '!!com.pwnsec.snake.BigBoss ["Snaaaaaaaaaaaaaake"]' > Skull_Face.yml

# Transfert du fichier vers l'appareil
adb push Skull_Face.yml /sdcard/Snake/Skull_Face.yml
```

### 6.3 Explication du payload

| Élément | Explication |
|---------|-------------|
| `!!com.pwnsec.snake.BigBoss` | Global tag YAML demandant l'instanciation de la classe BigBoss |
| `["Snaaaaaaaaaaaaaake"]` | Tableau contenant la chaîne attendue par le constructeur |
| **Résultat** | SnakeYAML appelle `new BigBoss("Snaaaaaaaaaaaaaake")` |
| **Déclenchement** | Le constructeur vérifie la chaîne et appelle `stringFromJNI()` |

---

## 7. LANCEMENT DE L'APPLICATION AVEC L'INTENT APPROPRIÉ

### 7.1 Commande ADB pour lancer l'activité avec extra

```bash
adb shell am start -n com.pwnsec.snake/.MainActivity -e SNAKE BigBoss
```

### 7.2 Explication de la commande

| Option | Description |
|--------|-------------|
| `adb shell am start` | Lance une activité via Activity Manager |
| `-n com.pwnsec.snake/.MainActivity` | Composant cible (package/activité) |
| `-e SNAKE BigBoss` | Extra String avec clé "SNAKE" et valeur "BigBoss" |

### 7.3 Flux d'exécution complet

```
┌─────────────────────────────────────────────────────────────────────────┐
│  1. ADB envoie l'Intent avec extra SNAKE=BigBoss                       │
└─────────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  2. MainActivity.onCreate() détecte extra                               │
│     → SNAKE != null et equals("BigBoss")                               │
└─────────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  3. Lecture du fichier /sdcard/Snake/Skull_Face.yml                    │
└─────────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  4. Parsing YAML avec SnakeYAML (version vulnérable 1.33)              │
│     → Payload: !!com.pwnsec.snake.BigBoss ["Snaaaaaaaaaaaaaake"]       │
└─────────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  5. Instanciation de BigBoss avec le paramètre                         │
│     → new BigBoss("Snaaaaaaaaaaaaaake")                                │
└─────────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  6. Constructeur BigBoss : vérifie la chaîne                           │
│     → input.equals("Snaaaaaaaaaaaaaake") = TRUE                        │
└─────────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  7. Appel à stringFromJNI() (fonction native dans libsnake.so)        │
└─────────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  8. Flag généré et affiché dans logcat                                 │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## 8. RÉCUPÉRATION DU FLAG VIA LOGCAT

### 8.1 Filtrage des logs

```bash
# Filtre spécifique pour le flag
adb logcat | grep -i "PWNSEC"

# Vue plus large des logs de l'application
adb logcat | grep -i "snake"

# Filtre avec timestamps
adb logcat -v time | grep -i "pwnsec"

# Pour capturer seulement après le lancement
adb logcat -c  # Clear logs
adb shell am start -n com.pwnsec.snake/.MainActivity -e SNAKE BigBoss
adb logcat | grep -i "pwnsec"
```

**Sortie attendue :**
```
12-15 10:30:45.123 D/snake   (12345): PWNSEC{W3'r3_N0t_T00l5_0f_The_g0v3rnm3n7_0R_4ny0n3_3ls3}
```

---

## 9. FLAG ATTENDU

```
PWNSEC{W3'r3_N0t_T00l5_0f_The_g0v3rnm3n7_0R_4ny0n3_3ls3}
```

---

## 10. DÉPISTAGE DES PROBLÈMES COURANTS

| Problème | Cause probable | Solution |
|----------|---------------|----------|
| L'application se ferme après patch | Patch incomplet | Vérifier toutes les méthodes de détection (Root, Emulator, Frida) |
| `am start` échoue | Package ou activité incorrect | Vérifier le nom exact avec `adb shell pm list packages` |
| Le fichier YAML n'est pas lu | Permission manquante | Accorder `READ_EXTERNAL_STORAGE` |
| `Yaml.load()` ne déclenche pas BigBoss | Chemin ou nom de fichier incorrect | Vérifier `/sdcard/Snake/Skull_Face.yml` |
| SnakeYAML version sécurisée | Version > 2.0 | Vérifier la version dans les dépendances |
| Flag non visible dans logcat | Filtre incorrect | Utiliser `adb logcat -s "snake"` ou chercher "JNI" |

### 10.1 Patch Smali - Détails supplémentaires

**Pour forcer le retour d'une fonction booléenne :**
```smali
# Au lieu de la logique originale
const/4 v0, 0x0    # Mettre 0x0 pour false
return v0
```

**Pour supprimer un appel à System.exit() :**
```smali
# Remplacer par un simple return-void
return-void
```

### 10.2 Vérification des permissions

```bash
# Lister toutes les permissions de l'application
adb shell dumpsys package com.pwnsec.snake | grep permission

# Accorder les permissions de stockage
adb shell pm grant com.pwnsec.snake android.permission.READ_EXTERNAL_STORAGE
adb shell pm grant com.pwnsec.snake android.permission.WRITE_EXTERNAL_STORAGE
```

---

## 11. SYNTHÈSE DES COMMANDES

| Commande | Description |
|----------|-------------|
| `jadx-gui snake.apk` | Analyse statique de l'APK |
| `apktool d snake.apk -o snake_smali` | Décompilation en Smali |
| `apktool b snake_smali -o snake_patched.apk` | Recompilation |
| `apksigner sign --ks debug.keystore snake_patched.apk` | Signature |
| `adb install -r snake_patched.apk` | Installation |
| `adb shell mkdir -p /sdcard/Snake` | Création du dossier |
| `adb push Skull_Face.yml /sdcard/Snake/` | Transfert du payload |
| `adb shell am start -n com.pwnsec.snake/.MainActivity -e SNAKE BigBoss` | Lancement avec Intent |
| `adb logcat \| grep -i "PWNSEC"` | Récupération du flag |

---

## 12. ARCHITECTURE DE L'EXPLOITATION

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                           PHASE 1 : PATCHING STATIQUE                       │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  snake.apk ──(apktool)──► snake_smali/                                     │
│                    │                                                        │
│                    ▼                                                        │
│  Patch des fichiers Smali :                                                 │
│  • RootDetection.smali    → forcer retour false                            │
│  • EmulatorDetection.smali → forcer retour false                           │
│  • FridaDetection.smali   → forcer retour false                            │
│                    │                                                        │
│                    ▼                                                        │
│  snake_patched.apk ──(signature)──► APK valide                             │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                          PHASE 2 : EXPLOITATION                             │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  1. Création du payload YAML :                                             │
│     !!com.pwnsec.snake.BigBoss ["Snaaaaaaaaaaaaaake"]                      │
│                                                                             │
│  2. Transfert vers /sdcard/Snake/Skull_Face.yml                            │
│                                                                             │
│  3. Lancement avec Intent :                                                │
│     adb shell am start -n com.pwnsec.snake/.MainActivity -e SNAKE BigBoss  │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                         PHASE 3 : DÉCLENCHEMENT                              │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  MainActivity.onCreate()                                                    │
│       │                                                                     │
│       ├──► SNAKE = "BigBoss" → Mode spécial                                │
│       │                                                                     │
│       └──► Lecture de /sdcard/Snake/Skull_Face.yml                         │
│                  │                                                          │
│                  ▼                                                          │
│          SnakeYAML.load() → Désérialisation unsafe                         │
│                  │                                                          │
│                  ▼                                                          │
│          new BigBoss("Snaaaaaaaaaaaaaake")                                 │
│                  │                                                          │
│                  ├──► Vérification : input.equals("Snaaaaaaaaaaaaaake") ✓  │
│                  │                                                          │
│                  └──► native stringFromJNI()                               │
│                           │                                                 │
│                           ▼                                                 │
│                   Flag généré et loggé                                      │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                          PHASE 4 : RÉCUPÉRATION                              │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  adb logcat | grep -i "PWNSEC"                                             │
│                                                                             │
│  Résultat : PWNSEC{W3'r3_N0t_T00l5_0f_The_g0v3rnm3n7_0R_4ny0n3_3ls3}       │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## 13. COMPARAISON AVEC LE LAB PRÉCÉDENT (FIRESTORM)

| Élément | FireStorm (Lab 18) | Snake (Lab 19) |
|---------|-------------------|----------------|
| **Niveau** | Medium | Hard |
| **Méthode principale** | Frida pour forcer l'exécution | Patching statique + exploitation YAML |
| **Anti-Frida** | Non | Oui (détection native) |
| **Anti-root/émulateur** | Non | Oui |
| **Vecteur d'attaque** | Appel de méthode direct | Désérialisation YAML (CVE-2022-1471) |
| **Déclenchement** | Frida script | Intent ADB |

---

## 14. BONNES PRATIQUES

- **Backup des fichiers Smali** avant modification
- **Test progressif** : patcher une détection à la fois
- **Utiliser un émulateur API 28 ou inférieur** pour éviter des protections supplémentaires
- **Vérifier les permissions** après installation
- **Nettoyer les logs avant le lancement** pour capturer uniquement le flag

---

## 15. CONCLUSION

### 15.1 Compétences acquises

- Analyse statique d'APK avec **Jadx-GUI**
- Décompilation et recompilation avec **apktool**
- **Patch Smali** pour bypasser les détections (root, émulateur, Frida)
- Compréhension de la vulnérabilité **CVE-2022-1471** (SnakeYAML unsafe deserialization)
- Utilisation d'**Intent ADB** pour déclencher un comportement spécifique
- Récupération de flag via **logcat**

### 15.2 Enseignements clés

- Les détections Java peuvent être facilement bypassées avec un patch Smali
- **Frida** n'est pas toujours utilisable (détections natives) → patching statique
- **SnakeYAML < 2.0** est vulnérable à la désérialisation arbitraire
- Un **Intent** peut être utilisé pour déclencher des modes cachés dans une application
- Le flag peut être généré dynamiquement sans être présent en clair dans l'APK

### 15.3 Flag final

```
PWNSEC{W3'r3_N0t_T00l5_0f_The_g0v3rnm3n7_0R_4ny0n3_3ls3}
```

---

**Laboratoire :** LAB 19 - Snake – Résolution détaillée étape par étape (PwnSec CTF 2024 Mobile Hard)
