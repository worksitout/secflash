// ServerInventory: what the newest finished audit saw on a server, in the same table style as an
// app's Inventory: the system facts, then tabs for packages, ports, containers and accounts. A
// server with only outside checks shows what it has and says the rest needs SecFlash on that box.
// Nothing shows until an audit has finished.
// Uses: hooks-servers (useLatestAudit), hooks-inventory (useServerPackages), EmptyState (StateNote),
// components/inventory/InventoryTable, ui/tabs, InventoryParts, auditData. Used by: ServerPage.
import { useServerPackages } from '@/api/hooks-inventory'
import { useLatestAudit } from '@/api/hooks-servers'
import { StateNote } from '@/components/EmptyState'
import { CountTab } from '@/components/inventory/InventoryTable'
import { Tabs, TabsContent, TabsList } from '@/components/ui/tabs'
import {
  AccountsPart,
  ContainersPart,
  PackagesPart,
  PortsPart,
  SystemSection,
} from './InventoryParts'
import type { AuditData } from './auditData'

export function ServerInventory({ serverId, isLocal }: { serverId: number; isLocal: boolean }) {
  const audit = useLatestAudit(serverId).data
  const packages = useServerPackages(serverId, '', 'all').data?.pages[0]?.counts.all
  if (audit?.status !== 'done') return null
  const data = audit.data as AuditData
  const errors = data.inventory_errors ?? []
  return (
    <>
      {data.inventory_error && (
        <div className="mb-4">
          <StateNote tone="attention">
            The server inventory could not run: {data.inventory_error}
          </StateNote>
        </div>
      )}
      {errors.length > 0 && (
        <div className="mb-4">
          <StateNote tone="attention">Could not read: {errors.join(', ')}.</StateNote>
        </div>
      )}
      <SystemSection data={data} />
      <section aria-label="Inventory" className="mb-4">
        <h2 className="mb-3 text-heading">Inventory</h2>
        <Tabs defaultValue="packages">
          <TabsList aria-label="Inventory">
            <CountTab value="packages" label="Packages" count={packages} />
            <CountTab
              value="ports"
              label="Ports"
              count={data.ports?.length ?? data.open_ports?.length}
            />
            <CountTab value="containers" label="Containers" count={data.containers?.length} />
            <CountTab value="accounts" label="Accounts" count={data.accounts?.login_users?.length} />
          </TabsList>
          <TabsContent value="packages">
            <PackagesPart packages={data.packages} serverId={serverId} isLocal={isLocal} />
          </TabsContent>
          <TabsContent value="ports">
            <PortsPart data={data} isLocal={isLocal} />
          </TabsContent>
          <TabsContent value="containers">
            <ContainersPart data={data} isLocal={isLocal} />
          </TabsContent>
          <TabsContent value="accounts">
            <AccountsPart accounts={data.accounts} isLocal={isLocal} />
          </TabsContent>
        </Tabs>
      </section>
    </>
  )
}
