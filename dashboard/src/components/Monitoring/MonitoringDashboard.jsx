import React from 'react'
import { Card, CardContent, CardHeader, CardTitle } from '../../components/ui/card'
import { Cloud, Activity } from 'lucide-react'

const MonitoringDashboard = () => {
  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold">Monitoring</h1>
          <p className="text-muted-foreground">System performance and metrics</p>
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>System Metrics</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="text-center py-8">
            <Cloud className="h-12 w-12 text-muted-foreground mx-auto" />
            <p className="text-muted-foreground mt-2">Monitoring data will appear here</p>
          </div>
        </CardContent>
      </Card>
    </div>
  )
}

export default MonitoringDashboard
