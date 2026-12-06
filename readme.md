# AWS Threat Detection, Monitoring, Incident Response & Forensics

منظومة معملية لأمن بيئات AWS، مبنية باستخدام **Terraform**، وتركّز على دورة العمل الأمنية من تسجيل الأحداث وتحليلها، إلى الاستجابة للحوادث وجمع الأدلة، ثم تنفيذ بعض إجراءات الاحتواء وإعداد تقرير ما بعد الحادث.

> **نطاق التوثيق:** هذا الملف يصف الكود الموجود في المستودع وحالة نشره وفق إعداد `main.tf` الحالي. وجود خدمة داخل مجلد Terraform لا يعني أنها منشورة أو مفعّلة في الحساب.

---

## 1. نظرة عامة

المشروع مقسّم إلى أربع مراحل:

| المرحلة | المجال | الحالة في `main.tf` |
|---|---|---|
| Week 1 | Logging & Audit Foundation | منشورة |
| Week 2 | Threat Detection Services | الكود موجود، لكن استدعاء الـ module معلّق |
| Week 3 | Incident Response & Forensics | منشورة |
| Week 3 Enhancement | System Acquisition & Post-Incident Reporting | منشورة |
| Week 4 | Automation & SOAR | منشورة |

الهدف هو توفير أساس مركزي للسجلات، وبيئة محاكاة للاستجابة للحوادث، ومسارات أتمتة منفصلة لعزل EC2 وإنتاج تقرير ما بعد الحادث.

## 2. المعمارية

ضع صورة المعمارية في المسار التالي:

`Deliverables/Diagrams/architecture-diagram.png`

```md
![AWS Threat Detection and Incident Response Architecture](Deliverables/Diagrams/architecture-diagram.png)
```

### تدفق العمل باختصار

1. **LOG:** تجمع CloudTrail وAWS Config وVPC Flow Logs وALB/S3 access logs السجلات في S3 وCloudWatch.
2. **ANALYZE:** تتيح Glue وAthena الاستعلام عن CloudTrail وVPC Flow Logs، بينما يراقب CloudWatch محاولات API غير المصرح بها.
3. **INVESTIGATE:** تستخدم إجراءات الاستجابة SSM لجمع معلومات النظام قبل العزل، وتُنشئ EBS snapshots لحفظ حالة الأقراص.
4. **CONTAIN:** يعزل سكربت الاستجابة مثيل EC2، ويمكنه تعطيل Access Key وإرفاق سياسة DenyAll مُدارة عند تمرير ARN لها.
5. **PRESERVE:** تُحسب بصمات SHA-256 وتُرفع ملفات الأدلة إلى Forensics S3 bucket.
6. **REPORT:** يرسل السكربت حدث `ContainmentCompleted` إلى EventBridge، والذي يشغّل Lambda لتوليد تقرير Markdown.

---

## 3. تفاصيل المراحل

<<<<<<< HEAD
### Week 1 — Logging & Audit Foundation

**الحالة: منشورة من خلال `module.week1_logging`.**
=======

<p align="center">
  <img src="Deliverables/Diagrams/Screenshot 2026-12-01 211254.png" alt="AWS Threat Detection, Monitoring, Incident Response & Forensics Architecture" width="100%" />
</p>
>>>>>>> 7711dc4a05f0ef4c51650b71c0c09e94fea845a5

#### مصادر السجلات

- **AWS CloudTrail — `main-audit-trail`:** يسجل أحداث الحساب، ويعمل كـ multi-region trail مع global service events، ويفعّل log file validation.
- **AWS KMS:** مفتاح مخصص لتشفير سجلات CloudTrail مع تفعيل key rotation. هذا لا يعني أن كل ملفات S3 في المشروع مشفّرة بمفتاح KMS.
- **AWS Config:** Configuration Recorder وDelivery Channel لتسجيل تغييرات إعداد الموارد.
- **VPC Flow Logs:** يسجل حركة الشبكة على مستوى الـ VPC المحدد في Terraform.
- **Application Load Balancer:** ALB تجريبي مفعّل عليه access logging إلى Central Logs Bucket. لا يعرّف الكود Listener أو Target Group، لذلك لا يُفترض وجود مسار تطبيق من ALB إلى EC2.
- **S3 Server Access Logging:** يرسل سجلات الوصول الخاصة بـ Central Logs Bucket إلى S3 Access Logs Bucket منفصل.

#### التخزين والتحليل

- **Central Logs S3 Bucket:** يستقبل سجلات CloudTrail وAWS Config وVPC Flow Logs وALB access logs.
- **S3 Access Logs Bucket:** يستقبل server access logs الخاصة بالـ Central Logs Bucket.
- كلا المخزنين يستخدمان إعدادات الحماية والتشفير المعرفة في Terraform؛ تشفير S3 الافتراضي هو SSE-S3 (`AES256`).
- **AWS Glue Data Catalog:** يحتوي على جداول خارجية لـ CloudTrail وVPC Flow Logs.
- **Amazon Athena:** قاعدة البيانات `security_audit_db` وWorkgroup باسم `security-workgroup` للاستعلام عن السجلات، مع حفظ نتائج الاستعلام في S3.

#### التنبيه

- **CloudWatch Logs:** يستقبل CloudTrail events.
- **Metric Filter:** يطابق أخطاء `UnauthorizedOperation` و`AccessDenied`.
- **CloudWatch Alarm:** يعمل عند وصول العدد إلى 3 أحداث أو أكثر خلال فترة 5 دقائق.
- لا توجد SNS notification action مضافة إلى هذا الـ Alarm في الكود الحالي.

### Week 2 — Threat Detection Services

**الحالة: الكود موجود، لكن غير منشور في الإعداد الحالي.**

ملفات Terraform الخاصة بالمرحلة موجودة داخل `modules/week2/`، لكن استدعاء `module "week2_threat_detection"` معلّق في `main.tf`.

الخدمات والموارد المعرفة في الكود تشمل:

- Amazon GuardDuty
- Amazon Detective
- Amazon Inspector
- Amazon Macie
- AWS Security Hub مع إعدادات Foundational Security Best Practices
- AWS Config managed rules
- Trusted Advisor-related EventBridge/Config resources

**مهم:** لا تعتبر هذه الخدمات جزءاً من مسار التشغيل الحالي، ولا تفترض أن findings يتم توليدها أو إرسالها إلى SOAR؛ لأن Week 2 غير مفعّلة حالياً.

### Week 3 — Incident Response & Forensics

**الحالة: منشورة من خلال `module.week3_incident_response`.**

#### بيئة المحاكاة

- EC2 Target Instance من Amazon Linux 2 وبحجم `t3.micro`.
- Default VPC الموجودة في الحساب.
- Security Group باسم `incident-response-lab-sg`.
- EC2 IAM Role وInstance Profile مع `AmazonSSMManagedInstanceCore`.
- IMDSv2 مطلوب على المثيل.
- IAM user وAccess Key مخصصان لمحاكاة سيناريو credential exposure.
- S3 bucket تجريبية لمحاكاة سيناريو سوء الإعداد، لكن Public Access Block مفعّل عليها بالكامل؛ لذلك لا توصف بأنها Public فعلياً.
- توجد سياسة IAM inline باسم `EmergencyContainmentDenyAll` مرتبطة بمستخدم المحاكاة، كما تُنشأ سياسة managed منفصلة بالاسم نفسه. يمكن لسكربت الاستجابة إرفاق الـ managed policy عند تمرير ARN لها.

#### جمع الأدلة قبل العزل

يوفر SSM Command Document باسم `depi-aws-ir-pre-isolation-sys-acq` جمع المعلومات التالية من EC2:

- معلومات النظام ووقت الجمع واسم المضيف ووقت التشغيل وKernel.
- قائمة العمليات الجارية.
- اتصالات ومنافذ الشبكة وواجهات الشبكة والمسارات.
- المستخدمون المسجلون حالياً وسجل آخر عمليات الدخول.
- ملفات SHA-256 للتحقق من سلامة الملفات المجمعة.

تُضغط الملفات وتُرفع إلى Forensics Evidence S3 Bucket تحت مسار خاص بالحادثة والمثيل.

> هذه العملية تجمع معلومات النظام والعمليات والشبكة والمستخدمين. لا تمثل RAM dump أو تصويراً كاملاً لذاكرة الجهاز.

#### EBS Forensic Snapshots

يوفر SSM Automation Document باسم `SOAR-Forensic-Evidence-Collection` إنشاء EBS snapshot لكل Volume مستهدف، مع إضافة Tags مثل `IncidentId` و`Purpose=ForensicEvidence`.

يستدعي `containment_forensics.sh` مستند الأتمتة عند توافر `SSM_AUTOMATION_ROLE_ARN`، ويتابع حالة التنفيذ قبل استكمال الخطوات.

#### سكربت الاستجابة

الملف: `modules/week3/containment_forensics.sh`

يقوم السكربت، بحسب المتغيرات والمدخلات المتاحة، بالخطوات التالية:

1. التحقق من وجود AWS CLI وصحة جلسة AWS.
2. حفظ وصف EC2 قبل العزل.
3. تشغيل SSM pre-isolation acquisition إذا تم تمرير اسم المستند واسم Evidence Bucket.
4. إنشاء EBS snapshots باستخدام SSM Automation عند توفير Automation Role، أو باستخدام EC2 API كمسار بديل.
5. استبدال Security Groups الخاصة بالمثيل بمجموعة العزل المحددة.
6. التحقق من ملكية Access Key للمستخدم المحدد ثم تعطيله.
7. إرفاق managed DenyAll policy اختيارياً عند تمرير ARN كوسيط خامس.
8. حفظ نتائج الإجراءات وبيانات المثيل.
9. تصدير آخر ما يصل إلى 50 CloudTrail events باستخدام `lookup-events`؛ هذا الاستعلام ليس مفلترًا تلقائياً على Incident ID.
10. حساب SHA-256 لملفات مجلد الأدلة ورفعها إلى S3 عند تحديد `EVIDENCE_BUCKET`.
11. إرسال حدث `ContainmentCompleted` إلى EventBridge.

**ملاحظة:** السكربت يعطّل المفتاح القديم؛ لا ينشئ Access Key جديداً تلقائياً. كما أن إنشاء snapshot أو نجاح رفع الأدلة يعتمد على الصلاحيات والإعدادات المتاحة وقت التشغيل.

### Week 3 Enhancement — Reporting

**الحالة: منشورة من خلال `module.week3_enhancement`.**

تضيف هذه الوحدة:

- SSM Command Document لجمع معلومات النظام قبل العزل.
- IAM permissions اللازمة لتشغيل أوامر SSM والتعامل مع Evidence S3 bucket.
- Forensics Evidence S3 bucket مع Versioning وSSE-S3 وPublic Access Block، إذا لم يتم تمرير اسم bucket موجود.
- Lambda باسم `aws-threat-detection-post-incident-report-gen`.
- EventBridge rule يستقبل الحدث `ContainmentCompleted` ويستدعي Lambda الخاصة بالتقرير.

تقرأ Lambda بيانات الحدث ومراجع الأدلة الموجودة تحت Incident prefix، ثم تنشئ تقرير Markdown يحتوي على الموارد المتأثرة ونتائج الإجراءات والأدلة وسبب الحادث المبدئي والدروس المستفادة، وتحفظه في مجلد `reports/` داخل Evidence bucket.

> التقرير يعتمد على المعلومات التي يرسلها حدث الاستجابة وعلى الملفات الموجودة في S3؛ لا يدّعي تأكيد Root Cause إذا لم تُرسل هذه المعلومة.

### Week 4 — Automation & SOAR

**الحالة: منشورة من خلال `module.week4_automation`.**

تحتوي المرحلة على مسارين منفصلين:

#### A. EC2 Isolation Workflow

`Custom IsolateEC2 Event`
→ `EventBridge Rule: custom-isolate-ec2`
→ `Lambda: soar-isolate-compromised-ec2`
→ `EC2 ModifyInstanceAttribute`
→ `Quarantine Security Group`

تستخرج Lambda معرّف EC2 من الحدث، وتتحقق من وجود المثيل وحالته وأن مجموعة العزل في نفس الـ VPC، ثم تستبدل Security Groups الخاصة بالمثيل بمجموعة العزل.

مجموعة العزل `soar-quarantine-isolation-sg` لا تحتوي على ingress أو egress rules.

**حدود هذا المسار:** EventBridge rule يستقبل حدثاً مخصصاً مصدره `depi.ir.containment` ونوعه `IsolateEC2`. لا يوجد في الإعداد الحالي ربط فعّال مع Security Hub؛ موارد Security Hub Custom Action وقاعدتها معلّقة في Terraform. كما أن سكربت `containment_forensics.sh` يرسل `ContainmentCompleted`، وليس `IsolateEC2`، لذلك مسار Lambda للعزل يحتاج حدث `IsolateEC2` منفصلاً.

#### B. Post-Incident Reporting Workflow

`ContainmentCompleted Event`
→ `EventBridge Report Rule`
→ `Report Generator Lambda`
→ `Forensics Evidence S3 Bucket`

يرسل سكربت الاستجابة حدث `ContainmentCompleted` بعد انتهاء خطواته، وتستخدمه قاعدة EventBridge لتشغيل Lambda التي تنشئ تقرير Markdown وتحفظه في S3.

#### العلاقة بين المسارين

المساران منفصلان: الأول يعزل EC2 عند وصول `IsolateEC2`، والثاني ينشئ التقرير عند وصول `ContainmentCompleted`. لا تنفذ Isolation Lambda عملية جمع الأدلة أو إنشاء EBS snapshots بنفسها؛ هذه المهام منسقة بواسطة سكربت الاستجابة وSSM.

---

## 4. متطلبات التشغيل

- Terraform بإصدار متوافق مع القيود الموجودة في `versions.tf`.
- AWS CLI مثبت ومهيأ.
- AWS credentials لها الصلاحيات اللازمة لإنشاء موارد المشروع.
- حساب AWS والمنطقة المحددة في متغيرات Terraform.
- تفعيل SSM Agent واتصال EC2 بخدمات Systems Manager حتى تنجح أوامر SSM.
- صلاحيات مناسبة لـ IAM وEC2 وS3 وCloudTrail وCloudWatch وAWS Config وKMS وSSM وLambda وEventBridge.

> قد تختلف إتاحة بعض الخدمات أو تكلفتها بحسب نوع الحساب والمنطقة. Week 2 غير مفعّلة في `main.tf` الحالي.

## 5. النشر باستخدام Terraform

نفّذ الأوامر من مجلد المشروع الذي يحتوي على `main.tf`:

```bash
terraform init
terraform validate
terraform plan
terraform apply
```

راجع خطة Terraform والتكلفة المتوقعة قبل الموافقة على `apply`.

لعرض المخرجات:

```bash
terraform output
```

من المخرجات المهمة:

- `aws_region`
- `target_instance_id`
- `isolation_sg_id`
- `forensics_evidence_bucket`
- `emergency_deny_all_policy_arn`
- `ssm_automation_role_arn`
- `ssm_forensic_runbook_name`
- `ssm_pre_isolation_document_name`

## 6. تشغيل سكربت Incident Response

السكربت موجود في:

`modules/week3/containment_forensics.sh`

مثال تشغيل:

```bash
export AWS_REGION="us-east-1"
export EVIDENCE_BUCKET="<forensics-evidence-bucket>"
export SSM_ACQUISITION_DOCUMENT="<pre-isolation-document-name>"
export SSM_AUTOMATION_ROLE_ARN="<ssm-automation-role-arn>"
export SSM_AUTOMATION_DOCUMENT="SOAR-Forensic-Evidence-Collection"

bash modules/week3/containment_forensics.sh \
  "<instance-id>" \
  "<quarantine-security-group-id>" \
  "<iam-user-name>" \
  "<old-access-key-id>" \
  "<emergency-deny-all-policy-arn>"
```

يمكن ترك بيانات IAM فارغة إذا لم يكن سيناريو Access Key مطلوباً، كما أن تمرير managed policy ARN اختياري. استخدم موارد المعمل فقط، وتأكد من صحة Instance ID وSecurity Group واسم المستخدم والمفتاح قبل التشغيل؛ فالسكربت ينفذ تغييرات احتواء فعلية.

## 7. اختبار مسار EventBridge Isolation بشكل منفصل

قاعدة العزل تستقبل حدثاً مخصصاً من النوع `IsolateEC2`. مثال لإرسال حدث تجريبي:

```bash
aws events put-events \
  --region us-east-1 \
  --entries '[
    {
      "Source": "depi.ir.containment",
      "DetailType": "IsolateEC2",
      "Detail": "{\"instance_id\":\"<instance-id>\"}"
    }
  ]'
```

استبدل `<instance-id>` بمثيل تجريبي تملكه. هذا الاختبار يستدعي Lambda العزل، وقد يقطع اتصال المثيل بالشبكة عند نجاحه.

## 8. هيكل المستودع

```text
test1/
├── main.tf
├── provider.tf
├── backend.tf
├── state_migrations.tf
├── variables.tf
├── outputs.tf
├── versions.tf
├── test.yaml
└── modules/
    ├── week1/
    │   ├── athena.tf
    │   ├── cloudtrail.tf
    │   ├── cloudwatch_logs.tf
    │   ├── config.tf
    │   ├── elb.tf
    │   ├── s3_logs.tf
    │   ├── vpc_flow_logs.tf
    │   ├── variables.tf
    │   └── outputs.tf
    ├── week2/
    │   ├── config_rules.tf
    │   ├── detective.tf
    │   ├── guardduty.tf
    │   ├── inspector.tf
    │   ├── macie.tf
    │   ├── securityhub.tf
    │   ├── trusted_advisor.tf
    │   ├── variables.tf
    │   └── outputs.tf
    ├── week3/
    │   ├── containment_forensics.sh
    │   ├── ec2_target.tf
    │   ├── ir_simulation.tf
    │   ├── variables.tf
    │   ├── outputs.tf
    │   └── enhancement/
    │       ├── memory_system_acquisition.tf
    │       ├── post_incident_report.tf
    │       └── post_incident_report_generator.zip
    └── week4/
        ├── eventbridge_isolation.tf
        ├── lambda_remediation.py
        ├── lambda_remediation.zip
        ├── soar_automation.tf
        ├── ssm_automation.tf
        ├── variables.tf
        └── outputs.tf
```

## 9. ملاحظات وحدود مهمة

- Week 2 موجودة كملفات Terraform، لكن استدعاءها معلّق في `main.tf`؛ لذلك لا تُحسب ضمن الموارد المنشورة حالياً.
- موارد Security Hub Custom Action وEventBridge integration الخاصة بها معلّقة أيضاً.
- لا يوجد ربط تلقائي بين Security Hub findings وIsolation Lambda في الإعداد الحالي.
- حدث `IsolateEC2` منفصل عن حدث `ContainmentCompleted`.
- ALB موجود ومفعّل له access logging، لكن لا يوجد Listener أو Target Group في الكود الحالي.
- S3 simulation bucket محمية بـ Public Access Block؛ لا تصفها بأنها public bucket فعلياً.
- جمع الأدلة عبر SSM لا ينفذ RAM dump.
- CloudTrail `lookup-events` في السكربت يجلب حتى 50 حدثاً دون فلترة مخصصة على الحادث.
- CloudWatch Alarm لا يملك SNS action في الكود الحالي.
- استخدم المشروع في بيئة اختبار تملكها فقط. بعض الموارد مثل ALB وAWS Config وKMS وCloudWatch وEC2 قد تُنتج تكاليف.
- `terraform destroy` قد يحذف موارد وبيانات المعمل. احتفظ بنسخة من الأدلة والتقارير قبل حذف الموارد، ولا تشغّل destroy قبل التأكد من أنك لم تعد تحتاج إلى البيانات.

## 10. التنظيف

عند الانتهاء من التجارب، راجع الموارد وخطة الحذف أولاً:

```bash
terraform plan -destroy
```

ثم نفّذ الحذف فقط بعد التأكد من أن جميع السجلات والأدلة المطلوبة محفوظة خارج الموارد التي سيتم حذفها:

```bash
terraform destroy
```

---

## Project Lifecycle

**LOG → ANALYZE → INVESTIGATE → CONTAIN → PRESERVE → REPORT**

هذا المشروع يوفّر مختبراً عملياً لبناء أساس التسجيل والتحليل، وتنفيذ إجراءات Incident Response، وحفظ الأدلة، وتجربة مسارات أتمتة محددة باستخدام خدمات AWS وTerraform.

---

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
<<<<<<< HEAD
=======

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
>>>>>>> 7711dc4a05f0ef4c51650b71c0c09e94fea845a5
