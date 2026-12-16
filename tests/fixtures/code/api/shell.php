<?php
$listing = `ls -la $dir`;
echo `cat {$_GET['file']}`;
return `ping -c 1 $host`;
$uptime = `uptime`;
$hint = "Run `make` in $dir, then `make install`";
log_cmd(
    "listing",
    `ls $dir`
);
