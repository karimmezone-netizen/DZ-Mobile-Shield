# رفع المشروع إلى GitHub

## الطريقة عبر Git / Termux

بعد فك ضغط `DZ-Mobile-Shield-v1.0.1-dev.zip` ادخل إلى مجلد المشروع الذي يحتوي على `settings.gradle.kts` ثم نفّذ:

```bash
git init
git add .
git status
git commit -m "Initial DZ Mobile Shield development source"
git branch -M main
git remote add origin https://github.com/USERNAME/REPOSITORY.git
git push -u origin main
```

استبدل `USERNAME/REPOSITORY` بعنوان المستودع الذي أنشأته في GitHub. إذا كان المستودع يحتوي مسبقاً على ملفات، اسحبها وادمجها قبل الدفع لتجنب استبدال تاريخ العمل.

## قبل الرفع

- لا ترفع ملفات `.jks` أو `.keystore` أو `.pem` الخاصة أو كلمات المرور.
- لا تضع ملف المفتاح الخاص لتوقيع قواعد `.dzdb` داخل المستودع.
- راجع `git status` قبل `git commit` وتأكد أن الملفات السرية مستبعدة عبر `.gitignore`.
- بعد الرفع افتح تبويب **Actions** وانتظر نتيجة `Android CI`. يجب فحص تقارير البناء والاختبارات وLint؛ وجود Workflow وحده لا يعني نجاح البناء.
