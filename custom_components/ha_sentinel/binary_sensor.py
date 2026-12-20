"""Monitoring and attack indicators."""

from homeassistant.components.binary_sensor import BinarySensorEntity

from . import SentinelEntity


async def async_setup_entry(hass, entry, async_add_entities):
    async_add_entities(
        SentinelFlag(entry.runtime_data, k)
        for k in (
            "active_attack",
            "brute_force_detected",
            "new_country_detected",
            "monitoring_online",
            "critical_threat",
        )
    )


class SentinelFlag(SentinelEntity, BinarySensorEntity):
    @property
    def is_on(self):
        return self.value in (True, "on")
