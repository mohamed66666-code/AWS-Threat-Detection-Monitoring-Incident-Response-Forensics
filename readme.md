# 🛡️ AWS Threat Detection, Monitoring, Incident Response & Forensics

## 📖 أولاً: ما هو المشروع وماذا يفعل؟

هذا المشروع عبارة عن **منظومة أمن سحابي متكاملة (End-to-End Cloud Security Operations)** مبنية بالكامل باستخدام منهجية البنية التحتية ككود (**Infrastructure as Code - Terraform**) على بيئة **Amazon Web Services (AWS)**.

يقوم المشروع بمحاكاة دورة حياة العمليات الأمنية الكاملة (**SecOps Lifecycle**) عبر أربعة مراحل متتابعة ومترابطة:

1. **التسجيل والتدقيق المركزي (Logging & Auditing):** جمع كافة سجلات النشاط والشبكة والوصول في مخزن مركزي مؤمّن ومشفّر ضد التلاعب.

2. **الاكتشاف الذكي والمراقبة (Threat Detection & Monitoring):** تحليل السجلات لحظياً لاكتشاف التهديدات، الثغرات، البيانات الحساسة، وأي انحراف عن معايير الامتثال الأمني.

3. **الاستجابة للحوادث والتحقيق الجنائي (Incident Response & Forensics):** تنفيذ محاكاة حقيقية لهجمات سحابية، واحتوائها وفق منهجية **NIST SP 800-61**، وجمع الأدلة الرقمية مع الحفاظ على سلامتها (**Chain of Custody**) وتحليل السبب الجذري (**RCA**).

4. **الأتمتة والاستجابة السريعة (SOAR Automation):** تحويل إجراءات الاحتواء اليدوية إلى استجابة تلقائية تعمل في ثوانٍ معدودة بمجرد اكتشاف التهديد.

## 🎯 ثانياً: ما هي فائدة المشروع والقيمة التي يقدمها؟

* **تقليص زمن الاكتشاف والاستجابة (MTTD & MTTR):** الانتقال من الفحص اليدوي البطيء إلى الرصد الفوري والاحتواء الآلي، مما يقلل نافذة الخطر أمام المهاجمين من ساعات إلى ثوانٍ.

* **حماية الأدلة الرقمية وموثوقيتها:** ضمان عدم ضياع البيانات المتطايرة (Volatile Data) عند عزل الخوادم المخترقة، وتوثيق كل دليل ببصمة رقمية (`SHA-256`) وسجل حيازة (`Chain of Custody`).

* **الامتثال والحوكمة المستمرة:** مراقبة البيئة السحابية بشكل دائم وفق معايير عالمية مثل **CIS AWS Foundations Benchmark** و **AWS Foundational Security Best Practices**.

* **توحيد إجراءات العمل (Standardization):** توفير أدلة استجابة قياسية (**IR Playbooks**) وقوالب تحقيق جاهزة تقلل الأخطاء البشرية تحت الضغط.

* **قابلة لإعادة النشر والتوسع:** بفضل كتابة المشروع بالكامل بـ **Terraform**، يمكن نشر المنظومة أو تحديثها أو تنظيف مواردها بضغطة زر واحدة.

## 🏗️ ثالثاً: المعمارية التفصيلية للمشروع (System Architecture)

### 1. المخطط المعماري الكامل (Architecture Diagram)

> **ملاحظة:** تأكد من وضع صورة المخطط المعماري داخل مجلد `Deliverables/Diagrams/` باسم `architecture-diagram.png` (أو تعديل اسم الملف أدناه ليطابق اسم الصورة داخل المجلد).

<p align="center">
  <img src="Deliverables/Diagrams/architecture-diagram.png" alt="AWS Threat Detection, Monitoring, Incident Response & Forensics Architecture" width="100%" />
</p>

### 2. شرح طبقات المعمارية وتدفق البيانات (Data & Control Flow)

تتكوّن المعمارية من **بيئة محمية (Protected Environment / Attack Surface)** تضم (`VPC + Subnets`, `EC2 Instances`, `Security Groups`, `IAM Users/Roles/Keys`, `S3 Buckets`) تتفاعل مع أربع مراحل أمنية متكاملة:

#### 🔹 المرحلة الأولى: تأسيس التسجيل والتدقيق المركزي (`Week 1 – Logging & Audit Foundation`)
* **جمع السجلات من كافة المصادر:**
  * **CloudTrail (`main-audit-trail`):** يسجل جميع استدعاءات الـ API والتغييرات الإدارية.
  * **AWS Config (`recorder + delivery`):** يتتبع تغييرات تكوين الموارد السحابية وحالتها.
  * **VPC Flow Logs (`ALL traffic`):** يراقب حركة البيانات الشبكية الداخلة والخارجة.
  * **ALB Access Logs & S3 Access Logs:** تسجل طلبات الوصول للتطبيقات وحاويات التخزين.
* **التشفير والتخزين المركزي الآمن:**
  * تُشفّر السجلات باستخدام مفتاح **AWS KMS CMK (`cloudtrail_key` مع تفعيل `rotation`)**.
  * تُخزّن جميعها في **Central Log Bucket** (`aws-threat-detection-logs-<account_id>`) مع تفعيل `BucketOwnerEnforced`، حظر الوصول العام، وتقسيم المسارات (`Prefixes`: `cloudtrail/`, `config/`, `vpc-flow-logs/`, `elb-logs/`, `s3-access-logs/`).
* **التحليل والإنذار الفوري:**
  * **Amazon Athena (`security-workgroup` & `security_audit_db`):** الاستعلام السريع عن السجلات عبر جداول خارجية (`External Tables`).
  * **CloudWatch Logs (`aws-trail/central-audit-logs`):** تطبيق `Metric Filter` لرصد محاولات الوصول غير المصرح بها (`UnauthorizedAPICalls >= 3 / 5 min`) وإطلاق إنذار فوري (`Alarm`).

#### 🔹 المرحلة الثانية: خدمات اكتشاف التهديدات (`Week 2 – Threat Detection Services`)
* **محركات الاكتشاف الذكية:**
  * **Amazon GuardDuty:** يحلل بيانات `CloudTrail`, `VPC Flow`, `DNS`, و `S3 data events` لاكتشاف الأنشطة الخبيثة.
  * **Amazon Inspector:** يفحص الخوادم والحزم لاكتشاف الثغرات الأمنية.
  * **Amazon Macie:** يكتشف البيانات الحساسة (`PII`) داخل حاويات S3.
  * **Config Rules & Trusted Advisor:** يتحققان من الالتزام بقواعد الأمان وأفضل الممارسات.
* **تجميع النتائج والتحقيق البصري:**
  * تتجمع كافة التنبيهات والنتائج في **AWS Security Hub** (وفق معيار `FSBP standard`).
  * يُستخدم **Amazon Detective** لتتبع العلاقات بين الكيانات وتحليل المسار الزمني للهجوم.

#### 🔹 المرحلة الثالثة: الاستجابة للحوادث والتحقيق الجنائي (`Week 3 – Incident Response & Forensics`)
* **بيئة المحاكاة المستهدفة:** تشمل خادم `IR Target EC2`، مستخدم `Compromised IAM User`، وحاوية `Public S3 (sim)`.
* **خطوات الاحتواء وجمع الأدلة المنهجية (عبر سكربت `containment_forensics.sh`):**
  1. **Forensic EBS Snapshot:** أخذ نسخة جنائية من قرص الخادم قبل أي تعديل.
  2. **Isolate EC2 (`Quarantine SG`):** نقل الخادم المصاب إلى مجموعة أمان معزولة (`zero in/egress`) لمنع انتشار الهجوم.
  3. **Deactivate Access Key:** تعطيل مفاتيح الوصول المسربة فوراً.
  4. **EmergencyContainment DenyAll:** إرفاق سياسة حظر شامل للمستخدم المخترق.
  5. **Export CloudTrail Events:** تصدير السجلات المرتبطة بالحادثة إلى مخزن الأدلة.
  6. **Chain of Custody:** توثيق سلسلة الحيازة وحساب البصمات الرقمية وإصدار **IR Report**.

#### 🔹 المرحلة الرابعة: الأتمتة والاستجابة السريعة (`Week 4 – Automation & SOAR`)
* **مسار التنفيذ الآلي:**
  * يستقبل **Amazon EventBridge** التنبيهات (`findings`) القادمة من `Security Hub`.
  * يقوم بتشغيل دالة **AWS Lambda (`Python 3.11`)** لتنفيذ الاحتواء الفوري (`Quarantine`) بالتكامل مع **AWS SSM Automation**.
* **إجراءات الاستجابة الآلية:**
  * **`soar-isolate-compromised-ec2`:** تنفيذ `ec2:ModifyInstanceAttribute` لعزل الخادم تلقائياً.
  * **`SOAR-Forensic-Evidence-Collection`:** إنشاء `EBS Snapshot` جنائي آلياً.
* **دورة عمل الـ SOAR Playbook:** تسير وفق أربع خطوات مترابطة: `Triage` ➔ `Enrich` ➔ `Contain` ➔ `Preserve`، وتنتهي بتوليد **IR Report** آلي.

## 👥 رابعاً: أعضاء الفريق ومسؤوليات كل عضو

تم توزيع العمل بنظام **الملكية المستمرة للمجال التقني** مع **قيادة أسبوعية** لضمان التكامل التام بين جميع أجزاء المشروع:

### 1. مروان سعداوي — مهندس معمارية الأمان ومسؤول الـ Logging *(قائد الأسبوع 1)*
* **ماذا عمل:** صمّم البنية التحتية لتسجيل الأحداث وحمايتها (`Central Log Bucket` و `KMS`)، وفعّل معايير الامتثال في `Security Hub`، ونفّذ سيناريو احتواء `Public S3 Bucket`، وصمّم معمارية الأتمتة `SOAR` وكتب الملخص التنفيذي.
* **التقنيات المستخدمة:** `AWS Organizations`, `CloudTrail`, `S3`, `KMS`, `IAM`, `Security Hub`, `Trusted Advisor`, `Terraform`, `draw.io`.
* **الهدف من شغله:** ضمان وجود مصدر سجلات مركزي آمن ومشفّر غير قابل للتلاعب، وتوحيد لوحة الامتثال الأمني.
* **من يستفيد من شغله:** **أميرة السيد وأحمد شوقي** (لتحليل السجلات وبناء التنبيهات)، **محمد الخباطي** (لمراجعة النتائج)، والإدارة غير التقنية (من خلال الـ `Executive Summary`).

### 2. أميرة السيد — مهندس مصادر اللوجات والتحليل *(Log Sources & Analytics Engineer)*
* **ماذا عملت:** فعّلت سجلات الشبكة والوصول وموازن الأحمال (`VPC Flow`, `S3 Access`, `ALB Logs`)، وبنت بيئة استعلام سريعة عبر `Athena`، وشغّلت `Inspector` و `Macie` لاكتشاف الثغرات والبيانات الحساسة، وجمعت الأدلة وبنت الخط الزمني (`Timeline`) وحسبت مؤشرات `MTTD/MTTR`.
* **التقنيات المستخدمة:** `VPC Flow Logs`, `S3 Access Logs`, `ALB/ELB Logs`, `Amazon Athena`, `AWS Glue`, `SQL`, `Amazon Inspector`, `Amazon Macie`, `Terraform`.
* **الهدف من شغلها:** تحويل السجلات الخام إلى إجابات تحقيق دقيقة (من؟ ومتى؟ ومن أين؟ وماذا فعل؟) وقياس كفاءة سرعة الاكتشاف والاستجابة.
* **من يستفيد من شغلها:** **أحمد شوقي** (لتطوير قواعد الاكتشاف)، **محمد الخباطي** (لبناء تحليل السبب الجذري `RCA`)، و**نوران طارق** (لتوثيق الأدلة ومقارنة الأداء قبل وبعد الأتمتة).

### 3. أحمد شوقي — مهندس الاكتشاف والمراقبة *(قائد الأسبوع 2)*
* **ماذا عمل:** ربط السجلات بـ `CloudWatch` و `AWS Config`، وفعّل منظومة الاكتشاف الذكي (`GuardDuty` و `Detective`) وقواعد الامتثال، ونفّذ سيناريو احتواء المفاتيح المسربة (`Exposed Access Keys`)، وبنى أتمتة الرد الفوري عليها.
* **التقنيات المستخدمة:** `CloudWatch (Logs, Metric Filters, Alarms)`, `AWS Config`, `GuardDuty`, `Detective`, `SNS`, `EventBridge`, `Lambda (Python)`, `Terraform`.
* **الهدف من شغله:** تحويل السجلات الصامتة إلى تنبيهات استباقية فورية وتقليص زمن احتواء تسريب بيانات الاعتماد إلى ثوانٍ.
* **من يستفيد من شغله:** **محمد الخباطي ومروان سعداوي** (لفرز التنبيهات وربطها بـ `MITRE ATT&CK`)، و**نوران طارق** (لدمج أتمتة المفاتيح في منظومة الـ `SOAR` والعرض العملي).

### 4. محمد الخباطي — قائد الاستجابة والتحقيق الجنائي *(قائد الأسبوع 3)*
* **ماذا عمل:** وضع منهجية الاستجابة المعتمدة (`NIST SP 800-61`) وقوالب العمل، وفرز التنبيهات وربطها بمصفوفة `MITRE ATT&CK`، وقاد سيناريو اختراق خادم `EC2` والتحقيق الجنائي، وكتب تحليل السبب الجذري (`RCA`) والتقرير التقني النهائي والدروس المستفادة.
* **التقنيات المستخدمة:** `NIST SP 800-61`, `MITRE ATT&CK`, `EC2 / EBS Snapshots`, `Security Groups & NACLs`, `Detective`, `Volatility`, `The Sleuth Kit`, `Athena`.
* **الهدف من شغله:** احتواء الاختراقات وفق تسلسل جنائي يحمي الأدلة الرقمية من التلف، وفهم الجذور الحقيقية للحوادث لمنع تكرارها.
* **من يستفيد من شغله:** **جميع أعضاء الفريق** (للالتزام بالمنهجية والـ Playbooks)، **نوران طارق** (لتحويل خطوات الاحتواء اليدوية إلى أتمتة)، والجهات الفنية والإدارية (من خلال التقرير التقني والـ `RCA`).

### 5. نوران طارق — مهندس الأتمتة ومنسق المشروع *(قائد الأسبوع 4)*
* **ماذا عملت:** أسست البنية التحتية المشتركة (`IaC`) والصلاحيات وقوالب التوثيق، وجمّعت `Detection Baseline`، وأدارت مخزن الأدلة وتوثيق سلسلة الحيازة (`Chain of Custody`)، وبنت سكربتات الاحتواء (`containment_forensics.sh`) وتحسينات جمع بيانات الذاكرة وتوليد التقارير عبر `SSM`، وطوّرت منظومة الأتمتة (`SOAR` و `lambda_remediation.py`) وقادت العرض العملي (`Demo`) والتجميع النهائي.
* **التقنيات المستخدمة:** `Terraform`, `Python (boto3)`, `AWS Lambda`, `EventBridge`, `SSM (Run Command & Automation)`, `Step Functions`, `Bash`, `Git`.
* **الهدف من شغلها:** توحيد بيئة العمل، ضمان سلامة الأدلة رقمياً، أتمتة الاستجابة للحوادث بالكامل، وإخراج المشروع كمنتج متكامل وجاهز للعرض.
* **من يستفيد من شغلها:** **جميع أعضاء الفريق** (بدءاً من البنية المشتركة وحتى العرض النهائي)، **محمد الخباطي وأميرة السيد** (من خلال سكربتات جمع الأدلة والتقارير الآلية)، ولجنة التقييم والجهات المستفيدة.

## 📂 خامساً: هيكل المشروع البرمجي (Repository Structure)

```text
├── Deliverables/
│   ├── Delivrables/                # المخرجات النهائية والتقارير المعتمدة (24 Deliverable)
│   ├── Diagrams/                   # المخططات المعمارية وتدفق البيانات (Architecture Diagrams)
│   └── Elkhabaty Enhancmet/        # تحسينات وإضافات التحقيق الجنائي والـ Playbooks
├── modules/
│   ├── week1/                      # مرحلة تأسيس السجلات والتدقيق
│   │   ├── athena.tf               # قواعد بيانات وجداول Athena للاستعلام السريع
│   │   ├── cloudtrail.tf           # إعداد CloudTrail وتشفيره بـ KMS
│   │   ├── cloudwatch_logs.tf      # مجموعات السجلات والفلاتر والإنذارات
│   │   ├── config.tf               # مسجل AWS Config
│   │   ├── elb.tf                  # سجلات موازن الأحمال ALB/ELB
│   │   ├── s3_logs.tf              # مخزن السجلات المركزي وسياسات الحماية
│   │   ├── vpc_flow_logs.tf        # سجلات حركة الشبكة
│   │   ├── variables.tf            # متغيرات الوحدة الأولى
│   │   └── outputs.tf              # مخرجات الوحدة الأولى
│   ├── week2/                      # مرحلة اكتشاف التهديدات والامتثال
│   │   ├── config_rules.tf         # قواعد الامتثال الآلية
│   │   ├── detective.tf            # خدمة التحقيق البصري Detective
│   │   ├── guardduty.tf            # محرك اكتشاف التهديدات GuardDuty
│   │   ├── inspector.tf            # فحص الثغرات Inspector
│   │   ├── macie.tf                # اكتشاف البيانات الحساسة Macie
│   │   ├── securityhub.tf          # لوحة تجميع التنبيهات ومعايير FSBP
│   │   ├── trusted_advisor.tf      # فحوصات Trusted Advisor
│   │   ├── variables.tf            # متغيرات الوحدة الثانية
│   │   └── outputs.tf              # مخرجات الوحدة الثانية
│   ├── week3/                      # مرحلة الاستجابة للحوادث والتحقيق الجنائي
│   │   ├── enhancement/            # تحسينات جمع الأدلة والتقارير الآلية
│   │   │   ├── memory_system_acquisition.tf
│   │   │   ├── post_incident_report.tf
│   │   │   └── post_incident_report_generator.zip
│   │   ├── containment_forensics.sh # سكربت الاحتواء وجمع الأدلة الجنائية
│   │   ├── ec2_target.tf           # الخادم المستهدف في محاكاة الاختراق
│   │   ├── ir_simulation.tf        # موارد محاكاة الهجمات (IAM / S3)
│   │   ├── variables.tf            # متغيرات الوحدة الثالثة
│   │   └── outputs.tf              # مخرجات الوحدة الثالثة
│   └── week4/                      # مرحلة الأتمتة والاستجابة السريعة (SOAR)
│       ├── lambda_remediation.py   # كود Python للاستجابة التلقائية والعزل
│       ├── lambda_remediation.zip  # حزمة النشر لدالة Lambda
│       ├── soar_automation.tf      # قواعد EventBridge وربط الأتمتة
│       ├── ssm_automation.tf       # مستندات أتمتة SSM للعزل وأخذ Snapshots
│       ├── variables.tf            # متغيرات الوحدة الرابعة
│       └── outputs.tf              # مخرجات الوحدة الرابعة
├── main.tf                         # نقطة الانطلاق الرئيسية وربط كافة الوحدات (Modules)
├── provider.tf                     # إعدادات مزود الخدمة AWS
├── backend.tf                      # إعدادات تخزين حالة Terraform (State)
├── variables.tf                    # المتغيرات العامة للمشروع
├── outputs.tf                      # المخرجات النهائية للمشروع
├── versions.tf                     # إصدارات Terraform والـ Providers
└── test.yaml                       # ملف اختبارات التحقق
```