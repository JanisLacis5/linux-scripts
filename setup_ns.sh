#!/usr/bin/env bash

set -e

usage()
{
    echo "Usage: $0 NS_NAME IF_TYPE [IP_MAIN] [IP_TEST_NS] [MAIN_IF_NAME] [NS_IF_NAME]"
    echo
    echo "Defaults:"
    echo "  IP_MAIN       10.0.0.1/24"
    echo "  IP_TEST_NS    10.0.0.2/24"
    echo "  MAIN_IF_NAME  veth1"
    echo "  NS_IF_NAME    veth2"
    echo
    echo "Examples:"
    echo "  $0 test veth"
    echo "  $0 test veth 192.168.1.1/24 192.168.1.2/24"
    echo "  $0 test veth 10.0.0.1/24 10.0.0.2/24 veth0 veth1"
}

trap 'usage >&2' ERR

if [[ "$1" == "-h" ]]; then
    usage
    exit 0
fi

if [[ $# -lt 2 || $# -gt 6 ]]; then
    usage >&2
    exit 1
fi

NS_NAME=$1
IF_TYPE=$2
IP_MAIN=${3:-10.0.0.1/24}
IP_TEST_NS=${4:-10.0.0.2/24}
MAIN_IF_NAME=${5:-veth1}
NS_IF_NAME=${6:-veth2}

# $NS_IF_NAME on the $NS_NAME, $MAIN_IF_NAME on the main ns

sudo ip netns add "$NS_NAME"
sudo ip link add "$NS_IF_NAME" type "$IF_TYPE" peer name "$MAIN_IF_NAME"
sudo ip link set "$NS_IF_NAME" netns "$NS_NAME"

sudo ip addr add "$IP_MAIN" dev "$MAIN_IF_NAME"
sudo ip netns exec "$NS_NAME" ip addr add "$IP_TEST_NS" dev "$NS_IF_NAME"

sudo ip netns exec "$NS_NAME" ip link set "$NS_IF_NAME" up
sudo ip link set "$MAIN_IF_NAME" up
