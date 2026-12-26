@echo off
rem START or STOP Services
rem ----------------------------------
rem Check if argument is STOP or START

if not ""%1"" == ""START"" goto stop

if exist C:\xampp-baru\hypersonic\scripts\ctl.bat (start /MIN /B C:\xampp-baru\server\hsql-sample-database\scripts\ctl.bat START)
if exist C:\xampp-baru\ingres\scripts\ctl.bat (start /MIN /B C:\xampp-baru\ingres\scripts\ctl.bat START)
if exist C:\xampp-baru\mysql\scripts\ctl.bat (start /MIN /B C:\xampp-baru\mysql\scripts\ctl.bat START)
if exist C:\xampp-baru\postgresql\scripts\ctl.bat (start /MIN /B C:\xampp-baru\postgresql\scripts\ctl.bat START)
if exist C:\xampp-baru\apache\scripts\ctl.bat (start /MIN /B C:\xampp-baru\apache\scripts\ctl.bat START)
if exist C:\xampp-baru\openoffice\scripts\ctl.bat (start /MIN /B C:\xampp-baru\openoffice\scripts\ctl.bat START)
if exist C:\xampp-baru\apache-tomcat\scripts\ctl.bat (start /MIN /B C:\xampp-baru\apache-tomcat\scripts\ctl.bat START)
if exist C:\xampp-baru\resin\scripts\ctl.bat (start /MIN /B C:\xampp-baru\resin\scripts\ctl.bat START)
if exist C:\xampp-baru\jetty\scripts\ctl.bat (start /MIN /B C:\xampp-baru\jetty\scripts\ctl.bat START)
if exist C:\xampp-baru\subversion\scripts\ctl.bat (start /MIN /B C:\xampp-baru\subversion\scripts\ctl.bat START)
rem RUBY_APPLICATION_START
if exist C:\xampp-baru\lucene\scripts\ctl.bat (start /MIN /B C:\xampp-baru\lucene\scripts\ctl.bat START)
if exist C:\xampp-baru\third_application\scripts\ctl.bat (start /MIN /B C:\xampp-baru\third_application\scripts\ctl.bat START)
goto end

:stop
echo "Stopping services ..."
if exist C:\xampp-baru\third_application\scripts\ctl.bat (start /MIN /B C:\xampp-baru\third_application\scripts\ctl.bat STOP)
if exist C:\xampp-baru\lucene\scripts\ctl.bat (start /MIN /B C:\xampp-baru\lucene\scripts\ctl.bat STOP)
rem RUBY_APPLICATION_STOP
if exist C:\xampp-baru\subversion\scripts\ctl.bat (start /MIN /B C:\xampp-baru\subversion\scripts\ctl.bat STOP)
if exist C:\xampp-baru\jetty\scripts\ctl.bat (start /MIN /B C:\xampp-baru\jetty\scripts\ctl.bat STOP)
if exist C:\xampp-baru\hypersonic\scripts\ctl.bat (start /MIN /B C:\xampp-baru\server\hsql-sample-database\scripts\ctl.bat STOP)
if exist C:\xampp-baru\resin\scripts\ctl.bat (start /MIN /B C:\xampp-baru\resin\scripts\ctl.bat STOP)
if exist C:\xampp-baru\apache-tomcat\scripts\ctl.bat (start /MIN /B /WAIT C:\xampp-baru\apache-tomcat\scripts\ctl.bat STOP)
if exist C:\xampp-baru\openoffice\scripts\ctl.bat (start /MIN /B C:\xampp-baru\openoffice\scripts\ctl.bat STOP)
if exist C:\xampp-baru\apache\scripts\ctl.bat (start /MIN /B C:\xampp-baru\apache\scripts\ctl.bat STOP)
if exist C:\xampp-baru\ingres\scripts\ctl.bat (start /MIN /B C:\xampp-baru\ingres\scripts\ctl.bat STOP)
if exist C:\xampp-baru\mysql\scripts\ctl.bat (start /MIN /B C:\xampp-baru\mysql\scripts\ctl.bat STOP)
if exist C:\xampp-baru\postgresql\scripts\ctl.bat (start /MIN /B C:\xampp-baru\postgresql\scripts\ctl.bat STOP)

:end

