#!/bin/bash

NGINX_VERSION_CONF_INPUT_PATH=/tmp/nginx.sourcefile.ver
if [ "${1}" == "--docker" ]; then
    docker run -it ${2} nginx -V > ${NGINX_VERSION_CONF_INPUT_PATH}
elif [ "${1}" == "--conf" ]; then
    cp ${2} ${NGINX_VERSION_CONF_INPUT_PATH}
else
    echo "Usage: ${0} [--conf <input nginx compilation flags file> | --docker <input docker name>] <compilation artifacts directory>"
    exit 1
fi
NGINX_VERSION_CONF_OUTPUT_PATH=/tmp/nginx.sourcefile.conf
dos2unix ${NGINX_VERSION_CONF_INPUT_PATH}
$(dirname $0)/nginx_version_extractor.sh -i ${NGINX_VERSION_CONF_INPUT_PATH} -o ${NGINX_VERSION_CONF_OUTPUT_PATH}
BUILD_OUTPUT_DIR=${3}

if [[ ${BUILD_OUTPUT_DIR} != /* ]]; then
    BUILD_OUTPUT_DIR=$(pwd)/${BUILD_OUTPUT_DIR}
fi

source ${NGINX_VERSION_CONF_OUTPUT_PATH}

CURRENT_PWD=$(pwd)

mkdir -p ${BUILD_OUTPUT_DIR}
cd ${BUILD_OUTPUT_DIR}

NGINX_SOURCE_NAME=nginx-${NGINX_VERSION}
NGINX_SOURCE_URL=https://nginx.org/download/${NGINX_SOURCE_NAME}.tar.gz

# Kong patches nginx core structs (e.g. ngx_http_headers_in_t since Kong 3.9.3), so a module built
# against vanilla nginx loads but reads wrong request fields. Build against Kong's OpenResty + patches.
IS_KONG=false
if grep -q "lua-kong-nginx-module" ${NGINX_VERSION_CONF_INPUT_PATH}; then
    IS_KONG=true
    if [[ -z ${KONG_VERSION} && "${1}" == "--docker" ]]; then
        KONG_VERSION=$(docker run -it ${2} kong version | grep -oE '[0-9]+(\.[0-9]+)+' | head -1)
    fi
    if [[ -z ${KONG_VERSION} ]]; then
        echo "Kong target detected: set KONG_VERSION to the target's 'kong version'"
        exit 1
    fi
    NGINX_SOURCE_NAME=openresty-$(grep -oE "openresty/[0-9.]+" ${NGINX_VERSION_CONF_INPUT_PATH} | cut -d/ -f2)
    NGINX_SOURCE_URL=https://openresty.org/download/${NGINX_SOURCE_NAME}.tar.gz
fi

wget --no-check-certificate ${NGINX_SOURCE_URL}
if [[ $? != 0 ]]; then
    echo "Failed to download NGINX source code. Path used: '${NGINX_SOURCE_URL}'"
    exit 1
fi

tar -xzvf ${NGINX_SOURCE_NAME}.tar.gz
if [[ $? != 0 ]]; then
    echo "Failed to untar NGINX source code. Tar file: '${NGINX_SOURCE_NAME}.tar.gz'"
    exit 1
fi

rm -f ${NGINX_SOURCE_NAME}.tar.gz

if [[ ${IS_KONG} == true ]]; then
    wget --no-check-certificate -O kong.tar.gz https://github.com/Kong/kong/archive/refs/tags/${KONG_VERSION}.tar.gz && \
        tar -xzf kong.tar.gz --wildcards "*/build/openresty/patches/nginx-${NGINX_VERSION}_*.patch"
    if [[ $? != 0 ]]; then
        echo "Failed to get Kong ${KONG_VERSION} nginx patches"
        exit 1
    fi
    for kong_patch in $(ls kong-${KONG_VERSION}/build/openresty/patches/nginx-${NGINX_VERSION}_*.patch | sort); do
        patch -p1 -d ${NGINX_SOURCE_NAME} < ${kong_patch}
        if [[ $? != 0 ]]; then
            echo "Failed to apply Kong patch: '${kong_patch}'"
            exit 1
        fi
    done
    rm -rf kong.tar.gz kong-${KONG_VERSION}
    mv ${NGINX_SOURCE_NAME}/bundle/nginx-${NGINX_VERSION} nginx-src
    rm -rf ${NGINX_SOURCE_NAME}
else
    mv nginx-${NGINX_VERSION} nginx-src
fi
cd nginx-src

if test ! -f configured.ok; then
    echo "Configuring nginx compiler: ./configure ${CONFIGURE_OPT} --with-cc-opt=\"${EXTRA_CC_OPT} ${LOCAL_CC_OPT}\" && touch configured.ok"
    ./configure ${CONFIGURE_OPT} --with-cc-opt="${EXTRA_CC_OPT} ${LOCAL_CC_OPT}" && touch configured.ok
else 
    echo "Nginx compiler already Configured...\n"
fi

if test ! -f configured.ok; then
    echo "Failed to configure NGINX source code"
    exit 1
fi

make && echo "${EXTRA_CC_OPT}" > cc_flags.mk
if [[ $? != 0 ]]; then
    echo "Failed to build NGINX source code"
    exit 1
fi

OUTPUT_FILE_NAME=include_paths.mk

ALL_INCS=$(cat objs/Makefile|grep -v \$\(ALL_INCS\) | awk '/ALL_INCS/' RS="\n\n" ORS="\n\n" | tr '\\' ' ')
ALL_INCS=${ALL_INCS/ALL_INCS =/}
ALL_INCS=$(sed "s/-I//g" <<< "${ALL_INCS}")

echo > include_paths.mk
for include in ${ALL_INCS}; do
    echo $include >> include_paths.mk
done

cd ${CURRENT_PWD}

if [ "${1}" == "--docker" ]; then
    cp -f $(dirname $0)/../../../docker/Dockerfile ${BUILD_OUTPUT_DIR}/Dockerfile
    sed -i "s|<DOCKER BASE IMAGE>|${2}|g" ${BUILD_OUTPUT_DIR}/Dockerfile
    docker run -it ${2} whoami > /tmp/usertouse
    USER_NAME="$(cat /tmp/usertouse)"
    rm /tmp/usertouse
    sed -i "s|<DOCKER USER>|${USER_NAME}|g" ${BUILD_OUTPUT_DIR}/Dockerfile
fi
