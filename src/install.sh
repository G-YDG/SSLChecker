#!/bin/bash
PATH=/bin:/sbin:/usr/bin:/usr/sbin:/usr/local/bin:/usr/local/sbin:~/bin
export PATH

plugin_name="ssl_checker"
plugin_path="/www/server/panel/plugin/${plugin_name}"

Install() {
    echo "正在安装 SSL证书监控 插件..."
    mkdir -p ${plugin_path}

    # 复制插件文件
    cp -f info.json ${plugin_path}/
    cp -f index.html ${plugin_path}/
    cp -f ssl_checker_main.py ${plugin_path}/
    cp -f config.json ${plugin_path}/

    # 如果域名列表不存在则复制默认的
    if [ ! -f "${plugin_path}/domains.txt" ]; then
        cp -f domains.txt ${plugin_path}/
    fi

    echo "安装完成"
}

Uninstall() {
    echo "正在卸载 SSL证书监控 插件..."
    rm -rf ${plugin_path}
    echo "卸载完成"
}

action=$1
if [ "${action}" == "install" ]; then
    Install
else
    Uninstall
fi
