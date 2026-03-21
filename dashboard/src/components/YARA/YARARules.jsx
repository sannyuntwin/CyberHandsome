import React from 'react'
import { Card, CardContent, CardHeader, CardTitle } from '../../components/ui/card'
import { Search, Shield } from 'lucide-react'

const YARARules = () => {
  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold">YARA Rules</h1>
          <p className="text-muted-foreground">Malware detection rules management</p>
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Detection Rules</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="text-center py-8">
            <Search className="h-12 w-12 text-muted-foreground mx-auto" />
            <p className="text-muted-foreground mt-2">YARA rules will appear here</p>
          </div>
        </CardContent>
      </Card>
    </div>
  )
}

export default YARARules
