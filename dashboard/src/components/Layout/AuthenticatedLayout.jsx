import React from 'react';
import { Outlet, Link } from 'react-router-dom';
import { Sidebar, SidebarContent, SidebarHeader, SidebarMenu, SidebarMenuItem, SidebarMenuButton, SidebarProviderComponent } from '../ui/sidebar';
import Header from '../Header';
import { Shield } from 'lucide-react';

const AuthenticatedLayout = ({ user, logout, navigation }) => {
  return (
    <SidebarProviderComponent>
      <div className="flex h-screen bg-background">
        <Sidebar>
          <SidebarHeader className="border-b">
            <div className="flex items-center space-x-2 px-4 py-2">
              <Shield className="h-6 w-6" />
              <span className="font-bold text-lg">CyberHandsome</span>
            </div>
          </SidebarHeader>
          <SidebarContent>
            <SidebarMenu>
              {navigation.map((item) => (
                <SidebarMenuItem key={item.href}>
                  <SidebarMenuButton asChild>
                    <Link to={item.href} className="flex items-center space-x-2">
                      <item.icon className="h-4 w-4" />
                      <span>{item.title}</span>
                    </Link>
                  </SidebarMenuButton>
                </SidebarMenuItem>
              ))}
            </SidebarMenu>
          </SidebarContent>
        </Sidebar>
        
        <div className="flex-1 flex flex-col overflow-hidden">
          <Header user={user} onLogout={logout} />
          
          <main className="flex-1 overflow-auto p-6">
            <Outlet />
          </main>
        </div>
      </div>
    </SidebarProviderComponent>
  );
};

export default AuthenticatedLayout;
