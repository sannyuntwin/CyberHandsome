import React from 'react'
import { Card, CardContent, CardHeader, CardTitle } from '../../components/ui/card'
import { Database, Cloud } from 'lucide-react'

const SIEMIntegration = () => {
  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold">SIEM Integration</h1>
          <p className="text-muted-foreground">Security information and event management</p>
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Integration Status</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="text-center py-8">
            <Database className="h-12 w-12 text-muted-foreground mx-auto" />
            <p className="text-muted-foreground mt-2">SIEM integration status will appear here</p>
          </div>
        </CardContent>
      </Card>
    </div>
  )
}

export default SIEMIntegration
