#pragma once
#include <phosphor-logging/log.hpp>
#include <sdbusplus/asio/connection.hpp>
#include <sdbusplus/asio/object_server.hpp>

#include <cstddef>
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

constexpr auto PROP_INTF = "org.freedesktop.DBus.Properties";
constexpr auto METHOD_GET = "Get";
constexpr auto METHOD_GET_ALL = "GetAll";
constexpr auto METHOD_SET = "Set";
constexpr auto MAPPER_BUSNAME = "xyz.openbmc_project.ObjectMapper";
constexpr auto MAPPER_INTERFACE = "xyz.openbmc_project.ObjectMapper";
constexpr auto MAPPER_PATH = "/xyz/openbmc_project/object_mapper";

using DbusProperty = std::string;
using Value =
    std::variant<uint8_t, uint16_t, std::string, std::vector<std::string>>;
using PropertyMap = std::map<DbusProperty, Value>;

struct pefConfInfo
{
    uint8_t PEFControl;
    uint8_t PEFActionGblControl;
    uint8_t PEFStartupDly;
    uint8_t PEFAlertStartupDly;
};

struct EvtFilterTblEntry
{
    uint8_t entry;
    uint8_t FilterConfig;
    uint8_t EvtFilterAction;
    uint8_t AlertPolicyNum;
    uint8_t EventSeverity;
    uint8_t GenIDByte1;
    uint8_t GenIDByte2;
    uint8_t SensorType;
    uint8_t SensorNum;
    uint8_t EventTrigger;
    uint16_t EventData1OffsetMask;
    uint8_t EventData1ANDMask;
    uint8_t EventData1Cmp1;
    uint8_t EventData1Cmp2;
    uint8_t EventData2ANDMask;
    uint8_t EventData2Cmp1;
    uint8_t EventData2Cmp2;
    uint8_t EventData3ANDMask;
    uint8_t EventData3Cmp1;
    uint8_t EventData3Cmp2;
};

struct AlertPolicyTbl
{
    uint8_t AlertPolicyEntry;
    uint8_t AlertPolicyGroupNum;
    uint8_t EnableAlert;
    uint8_t PolicyAction;
    uint8_t ChannelNo;
    uint8_t DestinationSel;
    std::string EventSpecificAlertStr;
    uint8_t AlertStingkey;
};

struct AlertStringTbl
{
    uint8_t AlertStrinEntry;
    uint8_t EventFilterSel;
    uint8_t AlertStringSet;
    uint16_t AlertString0;
    uint16_t AlertString1;
    uint16_t AlertString2;
};

struct pefDestSelector
{
    uint8_t LanChannel;
    uint8_t DestinationType;
};

// IPMI alert policy actions (Alert Policy Table entry, policy number bits[2:0])
enum AlertPolicyAction : uint8_t
{
    alertPolicyAlways = 0,
    alertPolicyPrevSuccessNextEntry = 1,
    alertPolicyPrevSuccessStop = 2,
    alertPolicyPrevSuccessNextChannel = 3,
    alertPolicyPrevSuccessNextDestType = 4,
};

static constexpr uint8_t alertPolicyActionMask = 0x07;

enum class AlertPolicyDecision
{
    send,
    skip,
    stop,
};

// Outcome of the previous alert sent within the same policy set
struct AlertPolicyState
{
    bool prevSuccess = false;
    uint8_t prevChannel = 0xFF;
    uint8_t prevDestType = 0xFF;
};

inline static AlertPolicyDecision evaluateAlertPolicy(
    uint8_t policyAction, uint8_t channel, uint8_t destType,
    const AlertPolicyState& state)
{
    if (!state.prevSuccess)
    {
        return AlertPolicyDecision::send;
    }

    switch (policyAction & alertPolicyActionMask)
    {
        case alertPolicyPrevSuccessNextEntry:
            return AlertPolicyDecision::skip;
        case alertPolicyPrevSuccessStop:
            return AlertPolicyDecision::stop;
        case alertPolicyPrevSuccessNextChannel:
            return (state.prevChannel == channel) ? AlertPolicyDecision::skip
                                                  : AlertPolicyDecision::send;
        case alertPolicyPrevSuccessNextDestType:
            return (state.prevDestType == destType) ? AlertPolicyDecision::skip
                                                    : AlertPolicyDecision::send;
        default:
            return AlertPolicyDecision::send;
    }
}

inline static std::string retrieveSensorTypeFromPath(const std::string& path,
                                                     uint8_t /*sensorType*/)
{
    // Path format: /xyz/openbmc_project/sensors/<type>/<name>
    size_t typeEnd = path.rfind('/');
    if (typeEnd == std::string::npos)
    {
        return path;
    }
    size_t typeStart = path.rfind('/', typeEnd - 1);
    if (typeStart == std::string::npos)
    {
        return path;
    }
    return path.substr(typeStart + 1, typeEnd - (typeStart + 1));
}

inline static std::string getSensorNameFromPath(const std::string& path)
{
    size_t nameStart = path.rfind('/');
    if (nameStart == std::string::npos)
    {
        return path;
    }
    return path.substr(nameStart + 1);
}

// Event Filter Table entry, Filter Configuration byte (IPMI spec, table
// 17-2): bit 7 enables the filter and bits [6:5] hold the filter type, where
// 00b is software configurable and 10b is manufacturer pre-configured.
// A manufacturer pre-configured filter is defined at build time. Software
// may only enable or disable it (bit 7 of FilterConfig); its type and every
// other field of the entry must stay as they are.
static constexpr uint8_t filterConfigTypeMask = 0x60;
static constexpr uint8_t filterConfigPreconfigured = 0x40;

inline static bool isPreconfiguredFilter(uint8_t filterConfig)
{
    return (filterConfig & filterConfigTypeMask) == filterConfigPreconfigured;
}

// Checks a new FilterConfig array against the current one: only the enable
// bit of an existing entry can change, never its type. An entry added by a
// longer array is software configurable, and a shorter array can't drop a
// manufacturer pre-configured entry.
inline static bool isFilterConfigWriteAllowed(
    const std::vector<uint8_t>& value, const std::vector<uint8_t>& current)
{
    for (size_t i = 0; i < value.size(); ++i)
    {
        const uint8_t currentConfig = i < current.size() ? current[i] : 0;
        if (((value[i] ^ currentConfig) & filterConfigTypeMask) != 0)
        {
            return false;
        }
    }
    for (size_t i = value.size(); i < current.size(); ++i)
    {
        if (isPreconfiguredFilter(current[i]))
        {
            return false;
        }
    }
    return true;
}

// Checks a write to an event filter field other than FilterConfig. Every
// field of a manufacturer pre-configured entry must keep its value, and the
// entry can't be dropped by a shorter array. Other entries are not checked.
// filterConfig is the current FilterConfig of the same list.
template <typename T>
inline static bool isPreconfiguredEntryUnchanged(
    const std::vector<uint8_t>& filterConfig, const std::vector<T>& value,
    const std::vector<T>& current)
{
    for (size_t i = 0; i < filterConfig.size(); ++i)
    {
        if (!isPreconfiguredFilter(filterConfig[i]))
        {
            continue;
        }
        if (i >= value.size() || (i < current.size() && value[i] != current[i]))
        {
            return false;
        }
    }
    return true;
}
