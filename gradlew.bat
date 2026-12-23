@echo off
setlocal
set APP_HOME=%~dp0
set GRADLE_VERSION=8.9
set DIST_DIR=%USERPROFILE%\.gradle\wrapper\dists\gradle-%GRADLE_VERSION%-bin\local
set GRADLE_BIN=%DIST_DIR%\gradle-%GRADLE_VERSION%\bin\gradle.bat
if not exist "%GRADLE_BIN%" (
  if not exist "%DIST_DIR%" mkdir "%DIST_DIR%"
  powershell -NoProfile -ExecutionPolicy Bypass -Command "$u='https://services.gradle.org/distributions/gradle-%GRADLE_VERSION%-bin.zip'; $z='%DIST_DIR%\gradle-%GRADLE_VERSION%-bin.zip'; $h=$z+'.sha256'; Invoke-WebRequest $u -OutFile $z; Invoke-WebRequest ($u+'.sha256') -OutFile $h; $expected=(Get-Content $h -Raw).Trim().Split(' ')[0].ToLower(); $actual=(Get-FileHash $z -Algorithm SHA256).Hash.ToLower(); if($actual -ne $expected){throw 'Gradle distribution SHA-256 mismatch'}; Expand-Archive -Force $z '%DIST_DIR%'"
)
call "%GRADLE_BIN%" -p "%APP_HOME%" %*
endlocal
