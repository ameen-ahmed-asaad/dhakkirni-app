# تجهيز ذكّرني للظهور في Google — مجاني

تمت إضافة:
- عناوين وأوصاف SEO للصفحات العامة.
- رابط canonical.
- Open Graph للمشاركة.
- بيانات منظمة JSON-LD.
- `robots.txt`.
- `sitemap.xml`.
- منع فهرسة صفحات الحساب والإدارة والدفع.
- دعم وسم تحقق Google من متغير Render.

## متغيرات Render
أضف:
- `SITE_URL` = `https://your-app.example`
- `GOOGLE_SITE_VERIFICATION` = القيمة فقط التي يعطيك Google داخل وسم التحقق. اتركه فارغًا إلى أن تحصل عليها.

## بعد النشر
1. افتح `https://your-app.example/robots.txt`
2. افتح `https://your-app.example/sitemap.xml`
3. في Search Console اختر URL prefix وأدخل رابط الموقع كاملًا.
4. اختر HTML tag وانسخ قيمة `content` فقط إلى متغير `GOOGLE_SITE_VERIFICATION`.
5. أعد النشر ثم اضغط Verify.
6. أرسل `sitemap.xml` من قسم Sitemaps.

كل هذه الخطوات مجانية. الظهور في النتائج قد يستغرق وقتًا ولا يضمن ترتيبًا أولًا.
