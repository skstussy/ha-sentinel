"""Security metrics."""

from homeassistant.components.sensor import SensorDeviceClass, SensorEntity
from homeassistant.util.dt import parse_datetime

from . import SentinelEntity

KEYS = [
    "failed_logins",
    "unique_ips",
    "threat_score",
    "blocked_ips",
    "last_attack",
    "security_health",
    "attacks_today",
    "attacks_this_week",
    "top_country",
    "active_incidents",
    "last_attack_country",
    "repeat_offenders",
    "monitored_sources",
]


async def async_setup_entry(hass, entry, async_add_entities):
    async_add_entities(SentinelSensor(entry.runtime_data, k) for k in KEYS)


class SentinelSensor(SentinelEntity, SensorEntity):
    @property
    def device_class(self):
        return SensorDeviceClass.TIMESTAMP if self.key == "last_attack" else None

    @property
    def native_value(self):
        if self.key == "last_attack":
            return parse_datetime(self.value) if isinstance(self.value, str) else None
        return self.value

    @property
    def extra_state_attributes(self):
        if self.key == "failed_logins":
            return {k: self.coordinator.data.get(k, []) for k in ("countries", "last")}
        return None
