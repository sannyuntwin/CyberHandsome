import React from 'react'
import { Card, CardContent, CardHeader, CardTitle } from '../../components/ui/card'
import { FileText, Shield } from 'lucide-react'

const FileMonitor = () => {
  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold">File Monitor</h1>
          <p className="text-muted-foreground">File integrity monitoring and change detection</p>
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>File Changes</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="text-center py-8">
            <FileText className="h-12 w-12 text-muted-foreground mx-auto" />
            <p className="text-muted-foreground mt-2">File monitoring data will appear here</p>
          </div>
        </CardContent>
      </Card>
    </div>
  )
}

export default FileMonitor
