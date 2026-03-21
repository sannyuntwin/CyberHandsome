import React from 'react'
import { Card, CardContent, CardHeader, CardTitle } from '../ui/card'
import { Settings as SettingsIcon } from 'lucide-react'

const SettingsPage = () => {
  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold">Settings</h1>
          <p className="text-muted-foreground">System configuration and preferences</p>
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>General Settings</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="text-center py-8">
            <SettingsIcon className="h-12 w-12 text-muted-foreground mx-auto" />
            <p className="text-muted-foreground mt-2">Settings configuration will appear here</p>
          </div>
        </CardContent>
      </Card>
    </div>
  )
}

export default SettingsPage
