@echo off
setlocal enabledelayedexpansion

:: fscan 
:: : run_perftest.bat 192.168.1.0/24

set TARGET=%1
if "%TARGET%"=="" (
    echo : run_perftest.bat ^<target^>
    echo : run_perftest.bat 192.168.1.0/24
    exit /b 1
)

set PORTS=22,80,443,3389,8080
set THREADS=100 200 400 600 800 1000 1500 2000
set OUTPUT=perf_results.csv

echo threads,duration_sec,timestamp > %OUTPUT%

echo === fscan  ===
echo : %TARGET%
echo : %PORTS%

for %%t in (%THREADS%) do (
    echo.
    echo [] =%%t

    :: 
    set START=%time%

    ::  fscan
    fscan.exe -h %TARGET% -p %PORTS% -t %%t -np -nopoc -o NUL 2>NUL

    :: 
    set END=%time%

    ::  PowerShell
    echo %%t,%START%-%END%,%date% >> %OUTPUT%
    echo : %%t 
)

echo.
echo : %OUTPUT%
echo  plot_results.py 
