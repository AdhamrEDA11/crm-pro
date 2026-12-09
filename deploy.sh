#!/bin/bash
# ============================================================
# CRM Pro — Deploy Script
# شغّله قبل كل firebase deploy
# ============================================================

DATE=$(date +%Y%m%d%H%M)
echo "🔄 Bumping version to: $DATE"

# Bump ?v= in HTML files
for f in dashboard.html login.html index.html; do
  if [ -f "$f" ]; then
    sed -i "s/?v=[0-9]*/?v=$DATE/g" "$f"
    echo "   ✅ $f"
  fi
done

# Bump SW_VERSION constant in sw.js
if [ -f "sw.js" ]; then
  sed -i "s/const SW_VERSION = '[0-9]*'/const SW_VERSION = '$DATE'/" sw.js
  echo "   ✅ sw.js"
fi

# Bump version.json  (polled every 2 min by all open tabs)
echo "{ \"version\": \"$DATE\" }" > version.json
echo "   ✅ version.json → $DATE"

echo ""
echo "🚀 Deploying to Firebase..."
firebase deploy --only hosting

echo ""
echo "✅ Done! All open tabs will show an update banner within 2 minutes."
