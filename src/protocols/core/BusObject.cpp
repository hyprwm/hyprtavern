#include "BusObject.hpp"
#include "Arguments.hpp"
#include "CoreProtocol.hpp"

#include <common/Wire.hpp>

namespace {
    hpHyprtavernCoreV1BusObjectExposeErrors toWire(Bus::eRegistryError error) {
        switch (error) {
            case Bus::eRegistryError::ALREADY_EXPOSED: return HP_HYPRTAVERN_CORE_V1_BUS_OBJECT_EXPOSE_ERRORS_ALREADY_EXPOSED;
            case Bus::eRegistryError::UNAUTHORIZED_PROVIDER: return HP_HYPRTAVERN_CORE_V1_BUS_OBJECT_EXPOSE_ERRORS_UNAUTHORIZED_PROVIDER;
            default: return HP_HYPRTAVERN_CORE_V1_BUS_OBJECT_EXPOSE_ERRORS_INVALID_REGISTRATION;
        }
    }
}

CBusObjectResource::CBusObjectResource(SP<CHpHyprtavernBusObjectV1Object> resource, uint32_t id, Bus::eProviderRole role) :
    m_resource(std::move(resource)), m_id(id), m_role(role) {
    m_resource->setDestroy([this] { PROTO::core->destroyResource(this); });
    m_resource->setOnDestroy([this] { PROTO::core->destroyResource(this); });

    m_resource->setExposeProtocol([this](const char* name, uint32_t version, const std::vector<const char*>& requirements, uint32_t exclusive) {
        if (exclusive > HP_HYPRTAVERN_CORE_V1_EXCLUSIVITY_MODE_EXCLUSIVE) {
            m_resource->error(HP_HYPRTAVERN_CORE_V1_PROTOCOL_ERRORS_INVALID_ARGUMENT, "invalid exclusivity mode");
            return;
        }

        auto permissions = Arguments::permissions(requirements);
        if (!permissions) {
            m_resource->error(permissions.error(), "invalid required permissions");
            return;
        }

        const auto RET = Bus::registry->exposeProtocol(
            m_id, m_role, {.name = name, .version = version, .requirements = std::move(*permissions), .exclusive = exclusive == HP_HYPRTAVERN_CORE_V1_EXCLUSIVITY_MODE_EXCLUSIVE});
        if (RET) {
            for (const auto ID : *RET) {
                if (const auto OTHER = PROTO::core->m_busObjects.find(ID); OTHER != PROTO::core->m_busObjects.end())
                    OTHER->second->sendProtocolWithdrawn(name);
            }

            return;
        }

        if (RET.error() == Bus::eRegistryError::LIMIT_REACHED) {
            m_resource->error(HP_HYPRTAVERN_CORE_V1_PROTOCOL_ERRORS_LIMIT_EXCEEDED, "too many protocols");
            return;
        }

        m_resource->sendExposeProtocolError(toWire(RET.error()), name);
    });

    m_resource->setExposeProperty([this](const char* name, const char* value) {
        if (!Bus::isValidPropertyName(name) || !Bus::isValidPropertyValue(value)) {
            m_resource->error(HP_HYPRTAVERN_CORE_V1_PROTOCOL_ERRORS_INVALID_PROPERTY, "invalid property");
            return;
        }

        if (!Bus::registry->exposeProperty(m_id, name, value))
            m_resource->error(HP_HYPRTAVERN_CORE_V1_PROTOCOL_ERRORS_LIMIT_EXCEEDED, "too many properties");
    });

    m_resource->setRequirePermissions([this](const std::vector<const char*>& requirements) {
        auto permissions = Arguments::permissions(requirements);
        if (!permissions) {
            m_resource->error(permissions.error(), "invalid required permissions");
            return;
        }

        Bus::registry->setRequirements(m_id, std::move(*permissions));
    });
}

CBusObjectResource::~CBusObjectResource() {
    m_resource->setOnDestroy({});

    if (Bus::registry)
        Bus::registry->remove(m_id);
}

uint32_t CBusObjectResource::id() const {
    return m_id;
}

void CBusObjectResource::sendNewFd(int fd, const std::string& token, const std::vector<std::string>& scope) {
    m_resource->sendNewFd(fd, token.c_str(), Wire::toCStrings(scope));
}

void CBusObjectResource::sendProtocolWithdrawn(const std::string& protocol) {
    m_resource->sendProtocolWithdrawn(protocol.c_str());
}
