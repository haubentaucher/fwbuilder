#!/bin/bash

export PATH="/opt/local/libexec/qt5/bin:/opt/local/bin:/opt/local/sbin:$PATH"
export QMAKE_MAC_SDK="${QMAKE_MAC_SDK:-macosx}"
export QMAKESPEC="${QMAKESPEC:-macx-clang}"
export QMAKE="${QMAKE:-qmake}"

initialize()
{
    QMAKE_PATH=$(command -v "$QMAKE")
    if [ -z "$QMAKE_PATH" ]; then
        echo "Cannot find qmake: $QMAKE"
        exit 1
    fi

    export QMAKE="$QMAKE_PATH"
    QT_BIN_DIR=$(dirname "$QMAKE_PATH")
    export PATH="$QT_BIN_DIR:$PATH"
    export QTDIR="${QTDIR:-$(cd "$QT_BIN_DIR/.." && pwd)}"

    if [ -z "${QMAKE_MACOSX_DEPLOYMENT_TARGET:-}" ]; then
        QT_INSTALL_LIBS=$("$QMAKE_PATH" -query QT_INSTALL_LIBS)
        QT_CORE="$QT_INSTALL_LIBS/QtCore.framework/QtCore"
        if [ -f "$QT_CORE" ] && command -v otool >/dev/null 2>&1; then
            QMAKE_MACOSX_DEPLOYMENT_TARGET=$(otool -l "$QT_CORE" | awk '
                /^[[:space:]]*cmd / {
                    build_version = ($0 ~ /LC_BUILD_VERSION/)
                    version_min = ($0 ~ /LC_VERSION_MIN_MACOSX/)
                    next
                }
                build_version && /minos/ { print $2; exit }
                version_min && /version/ { print $2; exit }
            ')
        fi
    fi
    export QMAKE_MACOSX_DEPLOYMENT_TARGET="${QMAKE_MACOSX_DEPLOYMENT_TARGET:-10.9}"

    export JOBS="${JOBS:-$(sysctl -n hw.ncpu)}"
    if [ -z "${MAKE:-}" ]; then
        if command -v gmake >/dev/null 2>&1; then
            export MAKE="gmake"
        else
            export MAKE="make"
        fi
    fi
    export MAKE
}

main()
{
    if [ $# -eq 0 ]; then
        usage
        exit
    fi

    case "$1" in
    -h | --help | help | usage )
        usage
        exit
        ;;
    esac

    initialize

    while [ "$1" != "" ]; do
        case $1 in
        -h | --help | help | usage )
            usage
            exit
            ;;
        all )
            configure
            compile
            bundle
            exit
            ;;
        configure )
            configure
            ;;
        compile )
            compile
            ;;
        bundle )
            bundle
            ;;
        * )
            usage
            exit 1
            ;;
        esac
        shift
    done
}

usage()
{
    echo "Usage: $0 [ all | configure | compile | bundle ]"
}

configure()
{
    echo "==> Configuring"
    ./autogen.sh \
        --prefix="${FWB_PREFIX:-/opt/local}" \
        --with-qmake="$QMAKE_PATH" \
        --without-ucdsnmp
    if [ $? -eq 0 ]; then
        echo "==> Done configuring"
    else
        exit 1
    fi
}

compile()
{
    echo "==> Compiling"
    "$MAKE" -j"$JOBS"
    if [ $? -eq 0 ]; then
        echo "==> Done compiling"
    else
        exit 1
    fi
}

bundle()
{
    echo "==> Bundling"
    APP_VERSION=$(cat VERSION.h | grep VERSION | awk '{ print $3 }' | tr -d '"')
    QT_VERSION_MAJOR=$("$QMAKE_PATH" -version | awk '/Using Qt version/ { ver=4; print $ver }' | awk -F. '{ major=1; print $major }')

    FWBUILDER_ROOT_DIR=$(pwd)
    TMP_BUNDLE_DIR=$(ls -d ${FWBUILDER_ROOT_DIR}/src/gui/*.app)
    test -z "$TMP_BUNDLE_DIR" && {
        echo "Cannot find GUI bundle. My best guess was in ${FWBUILDER_ROOT_DIR}/src/gui/"
        exit 1
    }

    TMP_BUNDLE=$(basename $TMP_BUNDLE_DIR)
    rm -rf $TMP_BUNDLE

    echo "==> Copying base bundle"
    cp -R ${FWBUILDER_ROOT_DIR}/src/gui/$TMP_BUNDLE .

    echo "==> Copying resources and libraries into bundle"
    mkdir -p ${TMP_BUNDLE}/Contents/Resources/os
    mkdir -p ${TMP_BUNDLE}/Contents/Resources/platform
    mkdir -p ${TMP_BUNDLE}/Contents/Resources/help
    mkdir -p ${TMP_BUNDLE}/Contents/Resources/configlets
    mkdir -p ${TMP_BUNDLE}/Contents/Resources/migration
    cp -R ${FWBUILDER_ROOT_DIR}/src/res/{*.xml,os,platform,help,configlets} ${TMP_BUNDLE}/Contents/Resources/
    cp ${FWBUILDER_ROOT_DIR}/src/libfwbuilder/etc/fwbuilder.dtd ${TMP_BUNDLE}/Contents/Resources/
    cp ${FWBUILDER_ROOT_DIR}/src/libfwbuilder/migration/*.xslt ${TMP_BUNDLE}/Contents/Resources/migration/

    echo "==> Copying binaries into bundle"
    cp ${FWBUILDER_ROOT_DIR}/src/fwbedit/fwbedit.app/Contents/MacOS/fwbedit ${TMP_BUNDLE}/Contents/MacOS/
    for binary in ipt nft pf ipf ipfw
    do
      cp ${FWBUILDER_ROOT_DIR}/src/$binary/fwb_$binary.app/Contents/MacOS/fwb_$binary ${TMP_BUNDLE}/Contents/MacOS/
    done

    BIN=${TMP_BUNDLE}/Contents/MacOS
    chmod +x ${BIN}/fwb*

    echo "==> Stripping binaries"
    strip ${BIN}/*

    echo "==> Running macdeployqt"
    macdeployqt ${TMP_BUNDLE} -executable=${BIN}/fwbedit -executable=${BIN}/fwb_ipt -executable=${BIN}/fwb_nft -executable=${BIN}/fwb_pf -executable=${BIN}/fwb_ipf -executable=${BIN}/fwb_ipfw

    if [ $? -eq 0 ]; then
        echo "==> Done bundling"
        echo "    To open bundle:"
        echo "    # open ${TMP_BUNDLE}/"
    else
        exit 1
    fi
}

main "$@"
