import React from 'react'
import { Card, CardContent, CardHeader, CardTitle } from '../../components/ui/card'
import { Brain, Activity } from 'lucide-react'

const BehavioralAnalytics = () => {
  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold">Behavioral Analytics</h1>
          <p className="text-muted-foreground">User behavior profiling and anomaly detection</p>
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Behavior Profiles</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="text-center py-8">
            <Brain className="h-12 w-12 text-muted-foreground mx-auto" />
            <p className="text-muted-foreground mt-2">Behavioral analytics data will appear here</p>
          </div>
        </CardContent>
      </Card>
    </div>
  )
}

export default BehavioralAnalytics
